"""Flask backend for the LIMITLESS live monitoring dashboard.

A single dashboard at ``http://127.0.0.1:9876`` that:

* serves the three-panel monitoring UI,
* tails ``sandbox_events.jsonl`` and ``security_events.jsonl``,
* optionally bridges the FastAPI WebSocket at
  ``ws://127.0.0.1:8000/ws/events`` (Option C: the dashboard server is a
  WebSocket *client*, and rebroadcasts everything to browsers over SSE),
* exposes filterable REST endpoints for history, sessions, stats and CSV.

The browser first tries a direct WebSocket connection to FastAPI and falls
back to the dashboard's SSE stream.  The server itself tails the JSONL logs,
so live events keep flowing even when the FastAPI server is not running.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import queue
import threading
import time
import webbrowser
from collections import Counter, OrderedDict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from flask import Flask, Response, jsonify, render_template, request

import event_schema
import rules_engine

# ---------------------------------------------------------------------------
# Paths and configuration
# ---------------------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
EVENT_LOG = BASE_DIR / "sandbox_events.jsonl"
SECURITY_LOG = BASE_DIR / "security_events.jsonl"
SESSION_LOG = BASE_DIR / "sandbox_sessions.jsonl"
SUPERVISOR_LOG = BASE_DIR / "supervisor_events.jsonl"
RULES_FILE = BASE_DIR / "project_rules.json"
AGENT_EVENTS_DIR = event_schema.events_dir()

DEFAULT_WS_URL = os.environ.get(
    "LIMITLESS_WS_URL", "ws://127.0.0.1:8000/ws/events"
)
WS_ENABLED = os.environ.get(
    "LIMITLESS_DASHBOARD_WS", "1"
).strip().lower() not in {"0", "false", "no", "off"}
REPLAY_LIMIT = int(os.environ.get("LIMITLESS_DASHBOARD_REPLAY", "20"))
TAIL_INTERVAL = float(os.environ.get("LIMITLESS_DASHBOARD_TAIL_INTERVAL", "0.4"))
SSE_KEEPALIVE = 12.0
MAX_CACHED_EVENTS = 10000
MAX_EVENT_PAYLOAD = 2000

RISK_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
ACTION_ALIASES = {
    "HTTP": "HTTP_REQUEST",
    "HTTP_REQUEST": "HTTP_REQUEST",
    "RUN": "RUN_COMMAND",
    "RUN_COMMAND": "RUN_COMMAND",
    "EXEC": "RUN_COMMAND",
    "READ": "READ",
    "WRITE": "WRITE",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


# ---------------------------------------------------------------------------
# Safe JSONL reading (cached by mtime + size)
# ---------------------------------------------------------------------------

_cache_lock = threading.Lock()
_jsonl_cache: dict[str, tuple[tuple[int, int], list[dict[str, Any]]]] = {}


def _signature(path: Path) -> tuple[int, int]:
    try:
        stat = path.stat()
        return (stat.st_mtime_ns, stat.st_size)
    except OSError:
        return (0, 0)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    """Parse a JSONL file, silently skipping malformed lines."""
    records: list[dict[str, Any]] = []

    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()

                if not line:
                    continue

                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue

                if isinstance(record, dict):
                    records.append(record)
    except OSError:
        return []

    return records


def _read_jsonl_cached(path: Path) -> list[dict[str, Any]]:
    signature = _signature(path)
    key = str(path)

    with _cache_lock:
        cached = _jsonl_cache.get(key)

        if cached is not None and cached[0] == signature:
            return [dict(record) for record in cached[1]]

    records = _read_jsonl(path)

    with _cache_lock:
        _jsonl_cache[key] = (signature, records)

    return [dict(record) for record in records]


# ---------------------------------------------------------------------------
# Agent event ingestion (<LIMITLESS_HOME>/events/*.jsonl)
# ---------------------------------------------------------------------------

_agent_cache_lock = threading.Lock()
_agent_jsonl_cache: dict[
    str, tuple[tuple[int, int], list[dict[str, Any]], int]
] = {}


def _agent_event_files() -> list[Path]:
    """Return the current agent JSONL files, sorted for stable output."""

    return _agent_event_files_in(AGENT_EVENTS_DIR)


def _read_agent_event_file(
    path: Path,
) -> tuple[list[dict[str, Any]], int]:
    """Parse one agent log into dashboard records.

    Malformed, complete lines are skipped and counted.  A final line without a
    newline is treated as a partial write: valid JSON is accepted, incomplete
    JSON is ignored until the producer finishes the line.
    """

    records: list[dict[str, Any]] = []
    invalid = 0

    try:
        with path.open(
            "r",
            encoding="utf-8",
            errors="replace",
            newline="",
        ) as handle:
            for line in handle:
                terminated = line.endswith("\n")
                text = line.strip()

                if not text:
                    continue

                try:
                    payload = json.loads(text)
                except json.JSONDecodeError:
                    if terminated:
                        invalid += 1

                    continue

                try:
                    event = event_schema.parse_event(payload)
                except (TypeError, ValueError):
                    invalid += 1
                    continue

                records.append(event_schema.to_dashboard_record(event))
    except OSError:
        return [], 0

    return records, invalid


def _read_agent_events_cached(path: Path) -> list[dict[str, Any]]:
    signature = _signature(path)
    key = str(path)

    with _agent_cache_lock:
        cached = _agent_jsonl_cache.get(key)

        if cached is not None and cached[0] == signature:
            return [dict(record) for record in cached[1]]

    records, invalid = _read_agent_event_file(path)

    with _agent_cache_lock:
        _agent_jsonl_cache[key] = (signature, records, invalid)

    return [dict(record) for record in records]


def _load_agent_events() -> list[dict[str, Any]]:
    """Return all agent events as dashboard records, oldest first."""

    records: list[dict[str, Any]] = []

    for path in _agent_event_files():
        for record in _read_agent_events_cached(path):
            record["_stream"] = "agent_events"
            records.append(record)

    records.sort(key=lambda item: str(item.get("timestamp") or ""))
    return records


def _agent_ingest_stats() -> dict[str, Any]:
    """Count agent files and malformed lines currently on disk."""

    files = _agent_event_files()
    invalid = 0

    for path in files:
        _read_agent_events_cached(path)

    with _agent_cache_lock:
        for path in files:
            cached = _agent_jsonl_cache.get(str(path))

            if cached is not None:
                invalid += cached[2]

    return {"files": len(files), "invalid_lines": invalid}


# ---------------------------------------------------------------------------
# Event normalization / filtering
# ---------------------------------------------------------------------------


def _record_verdict(record: dict[str, Any]) -> str:
    verdict = (
        record.get("security_decision")
        or record.get("decision")
        or (
            "BLOCK"
            if str(record.get("execution_result", "")).upper() == "BLOCK"
            else ""
        )
    )
    return str(verdict or "").upper()


def _record_action(record: dict[str, Any]) -> str:
    action = str(record.get("action") or "").upper()
    return ACTION_ALIASES.get(action, action)


def _record_target(record: dict[str, Any]) -> str:
    details = record.get("details")

    if not isinstance(details, dict):
        details = {}

    return str(
        record.get("requested_target")
        or record.get("target")
        or record.get("resolved_path")
        or details.get("command")
        or details.get("url")
        or details.get("path")
        or ""
    )


def _record_risk(record: dict[str, Any]) -> str:
    details = record.get("details")

    if not isinstance(details, dict):
        details = {}

    risk = str(record.get("risk") or details.get("risk") or "").upper()
    return _normalize_risk(risk) or ""


def _normalize_risk(value: Any) -> str:
    risk = str(value or "").upper()

    if risk in RISK_ORDER:
        return risk

    if risk in {"INFO", "NONE", "SAFE"}:
        return "LOW"

    return ""


def _max_risk(current: str, candidate: str) -> str:
    current = _normalize_risk(current)
    candidate = _normalize_risk(candidate)

    if not current:
        return candidate

    if not candidate:
        return current

    return (
        candidate
        if RISK_ORDER.get(candidate, 0) > RISK_ORDER.get(current, 0)
        else current
    )


def _load_all_events() -> list[dict[str, Any]]:
    """Return every stream merged, tagged with ``_stream``, newest first."""
    records: list[dict[str, Any]] = []

    for stream, path in (
        ("sandbox_events", EVENT_LOG),
        ("security_events", SECURITY_LOG),
    ):
        for record in _read_jsonl_cached(path):
            record["_stream"] = stream
            records.append(record)

    records.extend(_load_agent_events())

    records.sort(
        key=lambda item: str(item.get("timestamp") or ""),
        reverse=True,
    )
    return records


def _parse_multi(
    args: Any,
    *names: str,
    upper: bool = True,
) -> list[str]:
    values: list[str] = []

    for name in names:
        for raw in args.getlist(name):
            for part in str(raw).split(","):
                part = part.strip()

                if not part:
                    continue

                values.append(part.upper() if upper else part)

    return values


def _apply_filters(
    records: Iterable[dict[str, Any]],
    args: Any,
) -> list[dict[str, Any]]:
    sessions = set(_parse_multi(args, "session_id", "session", upper=False))
    agents = {
        value.lower()
        for value in _parse_multi(args, "agent_id", "agent", upper=False)
    }
    actions = set(_parse_multi(args, "action", "actions"))
    verdicts = set(_parse_multi(args, "verdict", "verdicts"))
    risks = set(_parse_multi(args, "risk", "risks"))
    query = str(args.get("q") or "").strip().lower()

    try:
        hours = int(args.get("hours") or 0)
    except (TypeError, ValueError):
        hours = 0

    since: Optional[str] = None

    if hours > 0:
        since = (
            datetime.now(timezone.utc) - timedelta(hours=hours)
        ).isoformat()

    before = str(args.get("before") or "").strip() or None

    selected: list[dict[str, Any]] = []

    for record in records:
        if sessions and str(record.get("session_id")) not in sessions:
            continue

        if agents:
            agent = str(record.get("agent_id") or "").lower()

            if not any(value in agent for value in agents):
                continue

        if actions and _record_action(record) not in actions:
            continue

        if verdicts and _record_verdict(record) not in verdicts:
            continue

        if risks and _record_risk(record) not in risks:
            continue

        timestamp = str(record.get("timestamp") or "")

        if since and (not timestamp or timestamp < since):
            continue

        if before and (not timestamp or timestamp >= before):
            continue

        if query:
            haystack = " ".join(
                [
                    _record_target(record),
                    str(record.get("reason") or ""),
                    str(record.get("matched_pattern") or ""),
                    str(record.get("agent_id") or ""),
                    str(record.get("session_id") or ""),
                    _record_action(record),
                ]
            ).lower()

            if query not in haystack:
                continue

        selected.append(record)

    return selected


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------


def _is_recent(timestamp: str, minutes: int = 30) -> bool:
    """Return True when *timestamp* is within the last *minutes*."""
    if not timestamp:
        return False

    try:
        parsed = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )
    except ValueError:
        return False

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)

    return (
        datetime.now(timezone.utc) - parsed
        <= timedelta(minutes=minutes)
    )


def _derive_risk(stats: dict[str, Any]) -> str:
    risk = _normalize_risk(stats.get("risk"))

    if risk:
        return risk

    if stats.get("blocked"):
        return "HIGH"

    return "LOW"


def _session_record(
    session_id: str,
    record: Optional[dict[str, Any]],
    stats: dict[str, Any],
) -> dict[str, Any]:
    record = record or {}

    if record.get("status"):
        status = str(record["status"]).upper()
    elif _is_recent(str(stats.get("last") or "")):
        # A session that only exists in the event log and is still writing
        # is a live, unfinished run.
        status = "ACTIVE"
    else:
        status = "UNKNOWN"

    total = record.get("total_actions")

    if total is None:
        total = stats.get("total", 0)

    allowed = record.get("allowed_actions")

    if allowed is None:
        allowed = stats.get("allowed", 0)

    blocked = record.get("blocked_actions")

    if blocked is None:
        blocked = stats.get("blocked", 0)

    return {
        "session_id": session_id,
        "agent_id": (
            record.get("agent_id")
            or stats.get("agent_id")
            or "unknown"
        ),
        "status": status,
        "risk": (
            _normalize_risk(record.get("risk"))
            or _derive_risk(stats)
        ),
        "started_at": record.get("started_at") or stats.get("first"),
        "finished_at": record.get("finished_at"),
        "last_event_at": stats.get("last"),
        "isolation_reason": record.get("isolation_reason"),
        "isolated_at": record.get("isolated_at"),
        "total_actions": int(total or 0),
        "allowed_actions": int(allowed or 0),
        "blocked_actions": int(blocked or 0),
        "boundary_violations": int(
            record.get("boundary_violations") or 0
        ),
        "container_name": record.get("container_name"),
        "event_count": int(stats.get("total", 0)),
    }


def _load_sessions() -> list[dict[str, Any]]:
    summaries: dict[str, dict[str, Any]] = {}

    for record in _read_jsonl_cached(SESSION_LOG):
        session_id = str(record.get("session_id") or "").strip()

        if session_id:
            summaries[session_id] = record

    stats: dict[str, dict[str, Any]] = {}

    for event in _read_jsonl_cached(EVENT_LOG):
        session_id = str(event.get("session_id") or "").strip()

        if not session_id:
            continue

        bucket = stats.setdefault(
            session_id,
            {
                "total": 0,
                "allowed": 0,
                "blocked": 0,
                "first": "",
                "last": "",
                "agent_id": "",
                "risk": "",
            },
        )
        bucket["total"] += 1
        verdict = _record_verdict(event)

        if verdict == "ALLOW":
            bucket["allowed"] += 1
        elif verdict == "BLOCK":
            bucket["blocked"] += 1

        timestamp = str(event.get("timestamp") or "")

        if timestamp and (
            not bucket["first"] or timestamp < bucket["first"]
        ):
            bucket["first"] = timestamp

        if timestamp > bucket["last"]:
            bucket["last"] = timestamp

        if not bucket["agent_id"]:
            bucket["agent_id"] = str(event.get("agent_id") or "")

        bucket["risk"] = _max_risk(
            bucket["risk"], _record_risk(event)
        )

    sessions = [
        _session_record(session_id, record, stats.get(session_id, {}))
        for session_id, record in summaries.items()
    ]

    # Sessions that are still running only exist in the event log.
    for session_id, bucket in stats.items():
        if session_id not in summaries:
            sessions.append(
                _session_record(session_id, None, bucket)
            )

    sessions.sort(
        key=lambda item: str(
            item.get("started_at")
            or item.get("last_event_at")
            or ""
        ),
        reverse=True,
    )
    return sessions


def _stats(sessions: list[dict[str, Any]]) -> dict[str, Any]:
    events = _load_all_events()
    verdicts = Counter(_record_verdict(event) or "UNKNOWN" for event in events)
    risks = Counter(_record_risk(event) or "UNKNOWN" for event in events)
    actions = Counter(_record_action(event) or "UNKNOWN" for event in events)
    isolated = sum(
        1 for session in sessions if session.get("status") == "ISOLATED"
    )
    active = sum(
        1 for session in sessions if session.get("status") == "ACTIVE"
    )

    return {
        "events": len(events),
        "sessions": len(sessions),
        "isolated_sessions": isolated,
        "active_sessions": active,
        "verdicts": dict(verdicts),
        "risks": dict(risks),
        "actions": dict(actions),
        "ws": _ws_bridge.status(),
    }


# ---------------------------------------------------------------------------
# Event hub + SSE subscribers
# ---------------------------------------------------------------------------


def _event_key(stream: str, event: dict[str, Any]) -> str:
    identifier = event.get("event_id") or event.get("request_id")

    if identifier:
        return f"{stream}:{identifier}"

    return "{}:{}:{}:{}".format(
        stream,
        event.get("timestamp"),
        event.get("action"),
        event.get("requested_target") or event.get("target"),
    )


class EventHub:
    """Fan out live events to SSE subscribers with de-duplication."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._subscribers: set[queue.Queue] = set()
        self._seen: "OrderedDict[str, float]" = OrderedDict()
        self._event_count = 0
        self._last_event_at: Optional[str] = None
        self._dropped = 0

    def subscribe(self) -> queue.Queue:
        subscriber: queue.Queue = queue.Queue(maxsize=MAX_EVENT_PAYLOAD)

        with self._lock:
            self._subscribers.add(subscriber)

        return subscriber

    def unsubscribe(self, subscriber: queue.Queue) -> None:
        with self._lock:
            self._subscribers.discard(subscriber)

    @property
    def event_count(self) -> int:
        with self._lock:
            return self._event_count

    @property
    def last_event_at(self) -> Optional[str]:
        with self._lock:
            return self._last_event_at

    def publish_event(
        self,
        stream: str,
        event: dict[str, Any],
    ) -> bool:
        if not isinstance(event, dict) or not stream:
            return False

        key = _event_key(stream, event)
        frame = {"stream": stream, "event": event}

        with self._lock:
            if key in self._seen:
                self._seen.move_to_end(key)
                return False

            self._seen[key] = time.time()

            while len(self._seen) > MAX_CACHED_EVENTS:
                self._seen.popitem(last=False)

            self._event_count += 1
            self._last_event_at = utc_now()

            for subscriber in list(self._subscribers):
                try:
                    subscriber.put_nowait(frame)
                except queue.Full:
                    try:
                        subscriber.get_nowait()
                    except queue.Empty:
                        pass

                    try:
                        subscriber.put_nowait(frame)
                    except queue.Full:
                        self._dropped += 1

        return True


# ---------------------------------------------------------------------------
# JSONL log tailer
# ---------------------------------------------------------------------------


class LogTailer:
    """Tail both JSONL logs and publish new records to the hub."""

    def __init__(
        self,
        hub: EventHub,
        files: Iterable[tuple[str, Path]],
        interval: float = TAIL_INTERVAL,
    ) -> None:
        self._hub = hub
        self._files = list(files)
        self._interval = interval
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._offsets: dict[str, int] = {}
        self._buffers: dict[str, bytes] = {}
        self._lock = threading.Lock()

    @property
    def running(self) -> bool:
        thread = self._thread
        return thread is not None and thread.is_alive()

    def start(self) -> None:
        with self._lock:
            if self.running:
                return

            # Only stream records appended after startup; history is served
            # by the snapshot frames.
            for stream, path in self._files:
                self._offsets[str(path)] = _file_size(path)
                self._buffers[str(path)] = b""

            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run,
                name="dashboard-log-tailer",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread

        if thread is not None:
            thread.join(2.0)

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                self.poll()
            except Exception as exc:  # noqa: BLE001 - never kill the thread
                print(f"[DASHBOARD] tailer error: {exc}")

    def poll(self) -> None:
        for stream, path in self._files:
            key = str(path)

            try:
                size = path.stat().st_size
            except OSError:
                continue

            offset = self._offsets.get(key, 0)

            if size < offset:
                offset = 0
                self._offsets[key] = 0

            if size == offset:
                continue

            try:
                with path.open("rb") as handle:
                    handle.seek(offset)
                    chunk = handle.read(size - offset)
            except OSError:
                continue

            if not chunk:
                continue

            self._offsets[key] = offset + len(chunk)
            data = self._buffers.get(key, b"") + chunk
            lines = data.split(b"\n")
            self._buffers[key] = lines.pop()

            for raw_line in lines:
                raw_line = raw_line.strip()

                if not raw_line:
                    continue

                try:
                    record = json.loads(raw_line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    continue

                if isinstance(record, dict):
                    self._hub.publish_event(stream, record)


class AgentEventTailer:
    """Re-scan the agent events directory and publish complete lines.

    Unlike :class:`LogTailer`, the set of files is discovered on every poll.
    New files are read from the beginning; files present at startup are
    skipped because the SSE snapshot already serves their history.  Partial
    trailing lines are buffered until the producer writes a newline, and
    malformed complete lines are skipped and counted.
    """

    def __init__(
        self,
        hub: EventHub,
        directory: Path = AGENT_EVENTS_DIR,
        interval: float = TAIL_INTERVAL,
    ) -> None:
        self._hub = hub
        self._directory = directory
        self._interval = interval
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._offsets: dict[str, int] = {}
        self._buffers: dict[str, bytes] = {}
        self._invalid_lines = 0
        self._lock = threading.Lock()

    @property
    def running(self) -> bool:
        thread = self._thread
        return thread is not None and thread.is_alive()

    @property
    def invalid_lines(self) -> int:
        with self._lock:
            return self._invalid_lines

    @property
    def files(self) -> int:
        return len(_agent_event_files_in(self._directory))

    def start(self) -> None:
        with self._lock:
            if self.running:
                return

            self._offsets.clear()
            self._buffers.clear()

            # History is served by the snapshot; only new bytes are streamed.
            for path in _agent_event_files_in(self._directory):
                key = str(path)
                offset, remainder = _tail_position(path)
                self._offsets[key] = offset
                self._buffers[key] = remainder

            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run,
                name="dashboard-agent-tailer",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread

        if thread is not None:
            thread.join(2.0)

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                self.poll()
            except Exception as exc:  # noqa: BLE001 - never kill the thread
                print(f"[DASHBOARD] agent tailer error: {exc}")

    def poll(self) -> None:
        files = _agent_event_files_in(self._directory)
        current = {str(path) for path in files}

        for path in files:
            key = str(path)

            try:
                size = path.stat().st_size
            except OSError:
                continue

            if key not in self._offsets:
                # A file created after startup: read it from the beginning.
                self._offsets[key] = 0
                self._buffers[key] = b""

            offset = self._offsets.get(key, 0)

            if size < offset:
                # Truncated or replaced; restart at the beginning.
                offset = 0
                self._offsets[key] = 0
                self._buffers[key] = b""

            if size == offset:
                continue

            try:
                with path.open("rb") as handle:
                    handle.seek(offset)
                    chunk = handle.read(size - offset)
            except OSError:
                continue

            if not chunk:
                continue

            self._offsets[key] = offset + len(chunk)
            data = self._buffers.get(key, b"") + chunk
            lines = data.split(b"\n")
            self._buffers[key] = lines.pop()

            for raw_line in lines:
                raw_line = raw_line.strip()

                if not raw_line:
                    continue

                try:
                    payload = json.loads(raw_line.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    with self._lock:
                        self._invalid_lines += 1

                    continue

                try:
                    event = event_schema.parse_event(payload)
                except (TypeError, ValueError):
                    with self._lock:
                        self._invalid_lines += 1

                    continue

                self._hub.publish_event(
                    "agent_events",
                    event_schema.to_dashboard_record(event),
                )

        # Drop bookkeeping for files that disappeared.
        for key in list(self._offsets):
            if key not in current:
                self._offsets.pop(key, None)
                self._buffers.pop(key, None)


def _tail_position(path: Path) -> tuple[int, bytes]:
    """Return an offset just after the last complete line and its remainder.

    A dashboard that starts while a producer is mid-line must not lose the
    completion of that line.  Reading the tail of the file and backing up to
    the last newline lets the tailer pick up the remainder on the next poll.
    """

    size = _file_size(path)

    if size <= 0:
        return 0, b""

    window = 64 * 1024
    start = max(0, size - window)

    try:
        with path.open("rb") as handle:
            handle.seek(start)
            tail = handle.read()
    except OSError:
        return size, b""

    newline = tail.rfind(b"\n")

    if newline < 0:
        # A single line larger than the window (or the whole file): fall back
        # to the current size rather than replaying an unbounded record.
        return (0, b"") if start == 0 else (size, b"")

    return start + newline + 1, tail[newline + 1 :]


def _agent_event_files_in(directory: Path) -> list[Path]:
    """Directory-scoped helper shared by the tailer and health endpoint."""

    try:
        if not directory.is_dir():
            return []

        return sorted(
            path
            for path in directory.glob("*.jsonl")
            if path.is_file()
        )
    except OSError:
        return []


# ---------------------------------------------------------------------------
# FastAPI WebSocket bridge (Option C)
# ---------------------------------------------------------------------------


class WebSocketBridge:
    """Connect to FastAPI's /ws/events as a client and republish frames."""

    def __init__(
        self,
        hub: EventHub,
        url: str = DEFAULT_WS_URL,
        enabled: bool = WS_ENABLED,
    ) -> None:
        self._hub = hub
        self.url = url
        self.enabled = enabled
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._connected = False
        self._last_error: Optional[str] = None
        self._last_event_at: Optional[str] = None
        self._received = 0
        self._reconnects = 0

    @property
    def running(self) -> bool:
        thread = self._thread
        return thread is not None and thread.is_alive()

    @property
    def connected(self) -> bool:
        with self._lock:
            return self._connected

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "url": self.url,
                "connected": self._connected,
                "last_error": self._last_error,
                "last_event_at": self._last_event_at,
                "received": self._received,
                "reconnects": self._reconnects,
            }

    def start(self) -> None:
        if not self.enabled:
            return

        with self._lock:
            if self.running:
                return

            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run,
                name="dashboard-ws-bridge",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread

        if thread is not None:
            thread.join(2.0)

    def _run(self) -> None:
        try:
            from websockets.sync.client import connect
        except ImportError as exc:  # pragma: no cover - dependency is declared
            with self._lock:
                self._last_error = f"websockets unavailable: {exc}"
            return

        while not self._stop.is_set():
            try:
                with connect(
                    self.url,
                    open_timeout=2.0,
                    close_timeout=1.0,
                    ping_interval=20.0,
                    ping_timeout=10.0,
                    max_size=4 * 1024 * 1024,
                ) as socket:
                    with self._lock:
                        self._connected = True
                        self._last_error = None

                    self._read_loop(socket)
            except Exception as exc:  # noqa: BLE001 - reconnect forever
                with self._lock:
                    self._last_error = str(exc) or exc.__class__.__name__
            finally:
                with self._lock:
                    self._connected = False
                    self._reconnects += 1

            self._stop.wait(3.0)

    def _read_loop(self, socket: Any) -> None:
        while not self._stop.is_set():
            try:
                raw = socket.recv(timeout=1.0)
            except TimeoutError:
                continue
            except Exception as exc:  # noqa: BLE001
                with self._lock:
                    self._last_error = str(exc)
                return

            if raw is None:
                return

            try:
                frame = json.loads(raw)
            except (TypeError, json.JSONDecodeError):
                continue

            if not isinstance(frame, dict):
                continue

            # connected/snapshot frames are not needed: the SSE endpoint
            # serves its own snapshot from the same JSONL files.
            if frame.get("type"):
                continue

            stream = frame.get("stream")
            event = frame.get("event")

            if not stream or not isinstance(event, dict):
                continue

            if self._hub.publish_event(str(stream), event):
                with self._lock:
                    self._received += 1
                    self._last_event_at = utc_now()


# ---------------------------------------------------------------------------
# SSE formatting + snapshot
# ---------------------------------------------------------------------------


def _sse_data(payload: Any) -> str:
    return "data: {}\n\n".format(
        json.dumps(payload, ensure_ascii=False, default=str)
    )


def _snapshot(limit: int = REPLAY_LIMIT) -> dict[str, list[dict[str, Any]]]:
    return {
        "sandbox_events": _read_jsonl_cached(EVENT_LOG)[-limit:],
        "security_events": _read_jsonl_cached(SECURITY_LOG)[-limit:],
        "agent_events": _load_agent_events()[-limit:],
    }


def _sse_generator(args: Any) -> Iterable[str]:
    subscriber = _hub.subscribe()

    try:
        yield "retry: 2000\n\n"
        yield _sse_data(
            {
                "type": "connected",
                "transport": "sse",
                "streams": [
                    "sandbox_events",
                    "security_events",
                    "agent_events",
                ],
                "replay_limit": REPLAY_LIMIT,
                "ws": _ws_bridge.status(),
                "timestamp": utc_now(),
            }
        )

        for stream, events in _snapshot().items():
            if events:
                yield _sse_data(
                    {
                        "type": "snapshot",
                        "stream": stream,
                        "events": events,
                        "replay": True,
                    }
                )

        while True:
            try:
                frame = subscriber.get(timeout=SSE_KEEPALIVE)
            except queue.Empty:
                yield ": keepalive\n\n"
                continue

            yield _sse_data(frame)
    finally:
        _hub.unsubscribe(subscriber)


# ---------------------------------------------------------------------------
# Flask app
# ---------------------------------------------------------------------------

app = Flask(
    __name__,
    static_folder=str(BASE_DIR / "static"),
    template_folder=str(BASE_DIR / "templates"),
)

_hub = EventHub()
_tailer = LogTailer(
    _hub,
    (("sandbox_events", EVENT_LOG), ("security_events", SECURITY_LOG)),
)
_agent_tailer = AgentEventTailer(_hub, AGENT_EVENTS_DIR)
_ws_bridge = WebSocketBridge(_hub, DEFAULT_WS_URL, WS_ENABLED)
_start_lock = threading.Lock()
_started = False


def _ensure_started() -> None:
    global _started

    if _started:
        return

    with _start_lock:
        if _started:
            return

        _tailer.start()
        _agent_tailer.start()
        _ws_bridge.start()
        _started = True


def _no_store(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store"
    return response


_rules_write_lock = threading.Lock()


@app.get("/")
def index() -> str:
    _ensure_started()

    ws_url = DEFAULT_WS_URL

    if _ws_bridge.enabled:
        ws_url = _ws_bridge.url

    config = {
        "ws_url": ws_url if _ws_bridge.enabled else "",
        "sse_url": "/events-stream",
        "events_url": "/api/events",
        "sessions_url": "/api/sessions",
        "stats_url": "/api/stats",
        "export_url": "/api/export.csv",
        "rules_url": "/api/rules",
        "replay_limit": REPLAY_LIMIT,
    }
    return render_template("dashboard.html", config=config)


@app.get("/favicon.ico")
def favicon() -> Response:
    return Response(status=204)


# ---- SSE ------------------------------------------------------------------


@app.get("/events-stream")
def events_stream_view() -> Response:
    _ensure_started()

    return Response(
        _sse_generator(request.args),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# ---- REST -----------------------------------------------------------------


@app.get("/api/events")
def api_events() -> Response:
    _ensure_started()

    records = _apply_filters(_load_all_events(), request.args)

    try:
        limit = int(request.args.get("limit", 200))
    except (TypeError, ValueError):
        limit = 200

    try:
        offset = int(request.args.get("offset", 0))
    except (TypeError, ValueError):
        offset = 0

    limit = max(1, min(limit, MAX_EVENT_PAYLOAD))
    offset = max(0, offset)
    page = records[offset : offset + limit]

    return _no_store(
        jsonify(
            {
                "events": page,
                "count": len(page),
                "total": len(records),
                "limit": limit,
                "offset": offset,
                "has_more": offset + limit < len(records),
            }
        )
    )


@app.get("/events")
def api_events_legacy() -> Response:
    """Backwards-compatible alias for the old dashboard."""
    return api_events()


@app.get("/api/sessions")
def api_sessions() -> Response:
    _ensure_started()

    sessions = _load_sessions()
    return _no_store(
        jsonify(
            {
                "sessions": sessions,
                "count": len(sessions),
            }
        )
    )


@app.get("/api/session/<session_id>")
def api_session(session_id: str) -> Response:
    _ensure_started()

    sessions = _load_sessions()
    summary = next(
        (
            session
            for session in sessions
            if session.get("session_id") == session_id
        ),
        None,
    )

    if summary is None:
        return _no_store(jsonify({"error": "session not found"})), 404

    events = [
        record
        for record in reversed(_read_jsonl_cached(EVENT_LOG))
        if str(record.get("session_id")) == session_id
    ]
    payload = dict(summary)
    payload["events"] = events[-100:]
    return _no_store(jsonify(payload))


@app.get("/session/<session_id>")
def api_session_legacy(session_id: str) -> Response:
    return api_session(session_id)


@app.get("/api/stats")
def api_stats() -> Response:
    _ensure_started()

    return _no_store(jsonify(_stats(_load_sessions())))


# ---- Rules engine ---------------------------------------------------------


def _serialize_rules() -> list[dict[str, Any]]:
    rules = rules_engine.load_rules(RULES_FILE)
    return [rule.to_dict() for rule in rules.values()]


@app.get("/api/rules")
def api_rules_list() -> Response:
    rules = _serialize_rules()
    return _no_store(jsonify({"rules": rules, "count": len(rules)}))


@app.post("/api/rules")
def api_rules_create() -> Response:
    payload = request.get_json(silent=True)

    try:
        rule = rules_engine.validate_rule_payload(payload)
    except ValueError as exc:
        return _no_store(jsonify({"error": str(exc)})), 400

    with _rules_write_lock:
        rules = dict(rules_engine.load_rules(RULES_FILE))

        if rule.id in rules:
            return _no_store(
                jsonify({"error": f"rule '{rule.id}' already exists"})
            ), 409

        rules[rule.id] = rule
        rules_engine.save_rules(rules, RULES_FILE)

    return _no_store(jsonify({"rule": rule.to_dict()})), 201


@app.put("/api/rules/<rule_id>")
def api_rules_update(rule_id: str) -> Response:
    payload = request.get_json(silent=True)

    with _rules_write_lock:
        rules = dict(rules_engine.load_rules(RULES_FILE))

        if rule_id not in rules:
            return _no_store(
                jsonify({"error": f"rule '{rule_id}' not found"})
            ), 404

        try:
            rule = rules_engine.validate_rule_payload(payload, rule_id=rule_id)
        except ValueError as exc:
            return _no_store(jsonify({"error": str(exc)})), 400

        rules[rule_id] = rule
        rules_engine.save_rules(rules, RULES_FILE)

    return _no_store(jsonify({"rule": rule.to_dict()}))


@app.delete("/api/rules/<rule_id>")
def api_rules_delete(rule_id: str) -> Response:
    with _rules_write_lock:
        rules = dict(rules_engine.load_rules(RULES_FILE))

        if rule_id not in rules:
            return _no_store(
                jsonify({"error": f"rule '{rule_id}' not found"})
            ), 404

        del rules[rule_id]
        rules_engine.save_rules(rules, RULES_FILE)

    return _no_store(jsonify({"deleted": rule_id}))


@app.get("/api/export.csv")
def api_export_csv() -> Response:
    _ensure_started()

    records = _apply_filters(_load_all_events(), request.args)

    try:
        limit = int(request.args.get("limit", 100000))
    except (TypeError, ValueError):
        limit = 100000

    records = records[: max(1, min(limit, 100000))]

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "timestamp",
            "stream",
            "session_id",
            "agent_id",
            "action",
            "target",
            "verdict",
            "risk",
            "resource_type",
            "reason",
            "matched_pattern",
            "event_id",
        ]
    )

    for record in records:
        writer.writerow(
            [
                record.get("timestamp", ""),
                record.get("_stream", ""),
                record.get("session_id", ""),
                record.get("agent_id", ""),
                _record_action(record),
                _record_target(record),
                _record_verdict(record),
                _record_risk(record),
                record.get("resource_type", ""),
                record.get("reason", ""),
                record.get("matched_pattern", ""),
                record.get("event_id") or record.get("request_id", ""),
            ]
        )

    return Response(
        buffer.getvalue(),
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": (
                'attachment; filename="limitless-events.csv"'
            ),
            "Cache-Control": "no-store",
        },
    )


@app.get("/health")
def health() -> Response:
    _ensure_started()

    return _no_store(
        jsonify(
            {
                "status": "ok",
                "dashboard": "running",
                "tailer": _tailer.running,
                "agent_tailer": _agent_tailer.running,
                "events_ingested": _hub.event_count,
                "last_event_at": _hub.last_event_at,
                "ws_bridge": _ws_bridge.status(),
                "agent_events": {
                    "directory": str(AGENT_EVENTS_DIR),
                    **_agent_ingest_stats(),
                    "tailer_invalid_lines": _agent_tailer.invalid_lines,
                },
                "logs": {
                    "sandbox_events": str(EVENT_LOG),
                    "security_events": str(SECURITY_LOG),
                    "sandbox_sessions": str(SESSION_LOG),
                },
            }
        )
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main(
    host: str = "127.0.0.1",
    port: int = 9876,
    debug: bool = False,
    ws_url: Optional[str] = None,
    ws_enabled: bool = True,
    open_browser: bool = False,
) -> None:
    global _ws_bridge

    if ws_url is not None or not ws_enabled:
        _ws_bridge = WebSocketBridge(
            _hub,
            ws_url or DEFAULT_WS_URL,
            ws_enabled,
        )

    url = f"http://{host if host not in {'0.0.0.0', '::'} else '127.0.0.1'}:{port}/"

    print("\n=== LIMITLESS Dashboard ===")
    print(f"  UI:         {url}")
    print(f"  SSE:        {url}events-stream")
    print(f"  Events API: {url}api/events")
    print(f"  Sessions:   {url}api/sessions")
    print(f"  Health:     {url}health")
    print(f"  WS bridge:  {_ws_bridge.url} "
          f"({'enabled' if _ws_bridge.enabled else 'disabled'})")
    print(f"  Sandbox log:  {EVENT_LOG}")
    print(f"  Security log: {SECURITY_LOG}")
    print("  The dashboard tails both logs directly, so it works even")
    print("  when the FastAPI server on :8000 is not running.")
    print("  Press Ctrl+C to stop\n")

    if open_browser:
        threading.Timer(
            1.0, lambda: webbrowser.open(url)
        ).start()

    app.run(
        host=host,
        port=port,
        debug=debug,
        threaded=True,
        use_reloader=False,
    )


def _parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="LIMITLESS live monitoring dashboard",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9876)
    parser.add_argument("--ws-url", default=DEFAULT_WS_URL)
    parser.add_argument("--no-ws", action="store_true")
    parser.add_argument("--open", action="store_true", dest="open_browser")
    parser.add_argument("--debug", action="store_true")
    return parser.parse_args(argv)


if __name__ == "__main__":
    arguments = _parse_args()
    main(
        host=arguments.host,
        port=arguments.port,
        debug=arguments.debug,
        ws_url=arguments.ws_url,
        ws_enabled=not arguments.no_ws,
        open_browser=arguments.open_browser,
    )
