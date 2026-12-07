import asyncio
import contextlib
import json
import logging
import os
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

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

# How many already-written events to send to a new client before live tailing.
REPLAY_LIMIT = 20

# Browser origins allowed to open /ws/events in addition to same-origin and
# loopback clients. Comma-separated, e.g. "https://app.example.com,https://x".
WS_ALLOWED_ORIGINS_ENV = "LIMITLESS_WS_ALLOWED_ORIGINS"

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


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


def _read_recent_events(path: Path, limit: int = REPLAY_LIMIT) -> list[Any]:
    """Return up to *limit* complete records from the end of a JSONL file.

    Reads backwards in growing blocks so a large log is not loaded whole.
    A trailing partial line (no newline yet) is ignored because it is not a
    complete record.
    """

    if limit <= 0:
        return []

    try:
        with path.open("rb") as handle:
            handle.seek(0, 2)
            position = handle.tell()
            block = 4096
            data = b""

            while position > 0 and data.count(b"\n") <= limit:
                read_size = min(block, position)
                position -= read_size
                handle.seek(position)
                data = handle.read(read_size) + data
                block = min(block * 2, 256 * 1024)
    except OSError:
        return []

    if not data:
        return []

    lines = data.split(b"\n")

    # Drop the final fragment unless the file ended with a newline.
    if not data.endswith(b"\n"):
        lines = lines[:-1]

    events: list[Any] = []

    for raw_line in [line for line in lines if line.strip()][-limit:]:
        try:
            events.append(json.loads(raw_line.decode("utf-8")))
        except (UnicodeDecodeError, json.JSONDecodeError):
            events.append({"raw": raw_line.decode("utf-8", errors="replace")})

    return events


def _configured_origins() -> set[str]:
    raw = os.environ.get(WS_ALLOWED_ORIGINS_ENV, "")
    return {
        item.strip().lower().rstrip("/")
        for item in raw.split(",")
        if item.strip()
    }


def _hostname(value: str) -> str:
    """Extract a lowercase hostname from a Host header (IPv6-safe)."""

    if not value:
        return ""

    value = value.strip().lower()

    if value.startswith("["):
        end = value.find("]")
        return value[1:end] if end != -1 else value

    if ":" in value:
        return value.rsplit(":", 1)[0]

    return value


def _origin_allowed(websocket: WebSocket) -> bool:
    """Allow loopback, same-origin, non-browser and configured origins.

    Native clients (the ``websockets`` Python client, curl, services) send no
    ``Origin`` header and are allowed. Browser clients are allowed when they
    come from localhost/127.0.0.1/::1 or from the same host that served the
    page they are on. Any other origin must be opted in via
    ``LIMITLESS_WS_ALLOWED_ORIGINS``.
    """

    origin = websocket.headers.get("origin")

    if not origin:
        return True

    parsed = urlsplit(origin)
    host = (parsed.hostname or "").lower()

    if host in _LOOPBACK_HOSTS:
        return True

    normalized = origin.strip().lower().rstrip("/")
    configured = _configured_origins()

    if normalized in configured or host in configured:
        return True

    request_host = _hostname(websocket.headers.get("host") or "")
    return bool(host) and host == request_host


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


class EventStreamManager:
    """Tail the JSONL logs and fan new records out to connected clients."""

    def __init__(self, streams: dict[str, Path] | None = None) -> None:
        self.streams: dict[str, Path] = dict(streams or EVENT_STREAMS)
        self._states: dict[str, _TailState] = {}

    def prime(self) -> None:
        """Start each tail at end-of-file so old records are not replayed live."""
        self._states = {
            name: _prime_tail_state(path)
            for name, path in self.streams.items()
        }

    def poll_once(self) -> None:
        if not self._states:
            self.prime()

        for name, path in self.streams.items():
            for payload in _read_new_events(path, self._states[name]):
                _broadcast(name, payload)

    async def run(self) -> None:
        self.prime()

        while True:
            self.poll_once()
            await asyncio.sleep(TAIL_POLL_SECONDS)

    def snapshot(self, limit: int = REPLAY_LIMIT) -> dict[str, list[Any]]:
        """Return recent events per stream for new-client replay."""
        return {
            name: _read_recent_events(path, limit)
            for name, path in sorted(self.streams.items())
        }


_event_stream = EventStreamManager()


async def _send_events(
    websocket: WebSocket,
    queue: asyncio.Queue,
) -> None:
    while True:
        message = await queue.get()
        await websocket.send_json(message)


async def _wait_for_disconnect(websocket: WebSocket) -> None:
    """Block until the peer closes the socket, then return cleanly."""

    try:
        while True:
            message = await websocket.receive()

            if message.get("type") == "websocket.disconnect":
                return
    except WebSocketDisconnect:
        return


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(
        _event_stream.run(),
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


@app.get("/health")
def health():
    """Liveness probe used by clients before opening the WebSocket."""

    return {
        "status": "ok",
        "streams": sorted(EVENT_STREAMS),
        "websocket": "/ws/events",
    }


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
    """Stream JSONL records from the security and sandbox logs.

    On connect a client receives:

    1. ``{"type": "connected", "streams": [...]}``
    2. one ``{"type": "snapshot", "stream": ..., "events": [...]}`` frame per
       stream, containing up to ``REPLAY_LIMIT`` recent records so dashboards
       can render history immediately
    3. every new record appended to ``security_events.jsonl`` or
       ``sandbox_events.jsonl`` while connected

    Browser origins are checked (loopback and same-origin are allowed; see
    ``_origin_allowed``). Native clients send no Origin and are accepted.
    This stream is unauthenticated, like the rest of the prototype; it
    exposes command strings, paths, and output, so keep the server bound to
    127.0.0.1 unless you put authentication in front of it.
    """

    if not _origin_allowed(websocket):
        await websocket.close(code=1008)
        return

    await websocket.accept()

    queue: asyncio.Queue = asyncio.Queue(maxsize=CLIENT_QUEUE_SIZE)
    _clients.add(queue)

    sender: asyncio.Task | None = None
    receiver: asyncio.Task | None = None

    try:
        await websocket.send_json(
            {
                "type": "connected",
                "streams": sorted(_event_stream.streams),
                "replay_limit": REPLAY_LIMIT,
            }
        )

        # Give a fresh client immediate context from both logs. Live events
        # queued during replay are delivered afterwards by the sender task.
        for stream, events in _event_stream.snapshot(REPLAY_LIMIT).items():
            await websocket.send_json(
                {
                    "type": "snapshot",
                    "stream": stream,
                    "events": events,
                    "replay": True,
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

    except WebSocketDisconnect:
        return

    except RuntimeError:
        # Starlette raises RuntimeError when the socket is already closed.
        return

    finally:
        _clients.discard(queue)

        for task in (sender, receiver):
            if task is not None:
                task.cancel()

        await asyncio.gather(
            *(task for task in (sender, receiver) if task is not None),
            return_exceptions=True,
        )
