import asyncio
import contextlib
import json
import logging
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

from policy_engine import evaluate_policy


logger = logging.getLogger("limitless.events")

BASE_DIR = Path(__file__).resolve().parent

# Logs written by this service and by sandbox_runtime.py.
SECURITY_LOG = BASE_DIR / "security_events.jsonl"
SANDBOX_LOG = BASE_DIR / "sandbox_events.jsonl"

EVENT_STREAMS = {
    "security_events": SECURITY_LOG,
    "sandbox_events": SANDBOX_LOG,
}

TAIL_POLL_SECONDS = 0.1
TAIL_READ_LIMIT = 64 * 1024
MAX_PARTIAL_LINE = 1024 * 1024
CLIENT_QUEUE_SIZE = 1000


class SecurityRequest(BaseModel):
    action: str
    target: str


class _TailState:
    """Byte offset and unterminated tail for one JSONL file."""

    __slots__ = ("offset", "partial")

    def __init__(self) -> None:
        self.offset = 0
        self.partial = b""


# One bounded queue per connected client. Only touched from the event loop.
_clients: set[asyncio.Queue] = set()


def _prime_tail_state(path: Path) -> _TailState:
    """Start at end-of-file so a long log is not replayed on startup."""
    state = _TailState()

    try:
        state.offset = path.stat().st_size
    except OSError:
        state.offset = 0

    return state


def _read_new_events(path: Path, state: _TailState) -> list[Any]:
    """Read complete new lines since the last poll.

    Files are read in binary so offsets stay valid for multi-byte UTF-8.
    An unterminated final line is carried over to the next poll.
    """

    try:
        size = path.stat().st_size
    except OSError:
        return []

    if size < state.offset:
        # Truncated or replaced: restart from the beginning.
        state.offset = 0
        state.partial = b""

    if size == state.offset:
        return []

    try:
        with path.open("rb") as handle:
            handle.seek(state.offset)
            chunk = handle.read(min(TAIL_READ_LIMIT, size - state.offset))
    except OSError as exc:
        logger.warning("cannot read %s: %s", path.name, exc)
        return []

    if not chunk:
        return []

    state.offset += len(chunk)

    data = state.partial + chunk
    lines = data.split(b"\n")
    state.partial = lines.pop()

    if len(state.partial) > MAX_PARTIAL_LINE:
        logger.warning("dropping oversized line from %s", path.name)
        state.partial = b""

    events: list[Any] = []

    for raw_line in lines:
        raw_line = raw_line.strip()

        if not raw_line:
            continue

        try:
            events.append(json.loads(raw_line.decode("utf-8")))
        except (UnicodeDecodeError, json.JSONDecodeError):
            events.append({"raw": raw_line.decode("utf-8", errors="replace")})

    return events


def _broadcast(stream: str, payload: Any) -> None:
    if not _clients:
        return

    message = {"stream": stream, "event": payload}

    for queue in list(_clients):
        try:
            queue.put_nowait(message)
            continue
        except asyncio.QueueFull:
            pass

        # Slow client: discard the oldest event and keep the newest.
        with contextlib.suppress(asyncio.QueueEmpty):
            queue.get_nowait()

        with contextlib.suppress(asyncio.QueueFull):
            queue.put_nowait(message)


async def _tail_events() -> None:
    states = {
        name: _prime_tail_state(path)
        for name, path in EVENT_STREAMS.items()
    }

    while True:
        for name, path in EVENT_STREAMS.items():
            for payload in _read_new_events(path, states[name]):
                _broadcast(name, payload)

        await asyncio.sleep(TAIL_POLL_SECONDS)


async def _send_events(
    websocket: WebSocket,
    queue: asyncio.Queue,
) -> None:
    while True:
        message = await queue.get()
        await websocket.send_json(message)


async def _wait_for_disconnect(websocket: WebSocket) -> None:
    while True:
        await websocket.receive()


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(
        _tail_events(),
        name="limitless-event-tailer",
    )

    try:
        yield
    finally:
        task.cancel()

        with contextlib.suppress(asyncio.CancelledError):
            await task

        _clients.clear()


app = FastAPI(lifespan=lifespan)


def log_event(request, result):
    event = {
        "request_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": request.action,
        "target": request.target,
        "decision": result["decision"],
        "risk": result["risk"],
        "resource_type": result["resource_type"],
        "reason": result["reason"],
    }

    with SECURITY_LOG.open("a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")


@app.post("/check")
def check_request(request: SecurityRequest):

    result = evaluate_policy(
        request.action,
        request.target,
    )

    log_event(request, result)

    return result


@app.websocket("/ws/events")
async def ws_events(websocket: WebSocket) -> None:
    """Stream new JSONL records from the security and sandbox logs.

    Intentionally unauthenticated, like the rest of this prototype. It
    exposes command strings, paths, and command output, so keep the
    server bound to 127.0.0.1.
    """

    await websocket.accept()

    queue: asyncio.Queue = asyncio.Queue(maxsize=CLIENT_QUEUE_SIZE)
    _clients.add(queue)

    sender: asyncio.Task | None = None
    receiver: asyncio.Task | None = None

    try:
        await websocket.send_json(
            {
                "type": "connected",
                "streams": sorted(EVENT_STREAMS),
            }
        )

        sender = asyncio.create_task(
            _send_events(websocket, queue),
        )
        receiver = asyncio.create_task(
            _wait_for_disconnect(websocket),
        )

        done, pending = await asyncio.wait(
            {sender, receiver},
            return_when=asyncio.FIRST_COMPLETED,
        )

        for task in pending:
            task.cancel()

        await asyncio.gather(*pending, return_exceptions=True)

        for task in done:
            with contextlib.suppress(Exception):
                task.result()

    finally:
        _clients.discard(queue)

        for task in (sender, receiver):
            if task is not None:
                task.cancel()

        await asyncio.gather(
            *(task for task in (sender, receiver) if task is not None),
            return_exceptions=True,
        )
