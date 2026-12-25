"""Retroactive ingestion of Codex rollout transcripts.

Codex stores one compressed JSONL transcript per session under
``~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl.zst``.  This module decodes those
files, maps tool activity to the canonical :class:`event_schema.AgentEvent`,
and appends one event file per session under ``<LIMITLESS_HOME>/events``.

The parser is intentionally defensive:

* unknown top-level record types are skipped and counted;
* unknown tool names become ``TOOL`` with the raw type retained in ``details``;
* a corrupt compressed file or malformed line is reported and skipped, never
  raised to the caller;
* event ids are derived deterministically from session id, record ordinal, and
  sub-index, so re-reading a file (including ``--fresh``) cannot duplicate
  events already present in the per-session output file.

Two Codex transcript shapes are supported.  Newer Codex builds record a tool
call in ``response_item`` and its structured result in ``event_msg``.  This
module prefers the structured ``item_completed`` items when a session contains
them (they carry exact command, patch, and web metadata) and falls back to the
raw ``response_item`` tool calls for older or synthetic transcripts.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

import event_redaction
import event_schema

AGENT_ID = "codex"
EVENT_TYPE = "tool_call"
CURSOR_VERSION = 1
WATCH_INTERVAL_SECONDS = 30
INGEST_DIRNAME = "ingest"
CURSOR_FILENAME = "codex-cursor.json"
DEFAULT_SESSIONS_DIR = Path.home() / ".codex" / "sessions"

_UUID_RE = re.compile(
    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12})"
)

# response_item payload types that carry a tool invocation.
_CALL_TYPES = {
    "function_call",
    "custom_tool_call",
    "local_shell_call",
    "shell_call",
    "tool_call",
    "mcp_tool_call",
    "computer_call",
}

# response_item payload types that are known non-actions.
_NON_ACTION_RESPONSE_TYPES = {
    "message",
    "reasoning",
    "function_call_output",
    "custom_tool_call_output",
    "local_shell_call_output",
    "shell_call_output",
    "tool_call_output",
    "mcp_tool_call_output",
    "computer_call_output",
}

# event_msg item types that are known non-actions.
_NON_ACTION_ITEM_TYPES = {
    "UserMessage",
    "AgentMessage",
    "Reasoning",
}

_STRUCTURED_ACTION_ITEMS = {
    "CommandExecution",
    "FileChange",
    "McpToolCall",
    "Extension",
    "ImageView",
}

_SHELL_NAMES = {
    "shell",
    "exec",
    "exec_command",
    "command",
    "terminal",
    "bash",
    "run",
    "run_command",
    "local_shell",
    "shell_command",
}

_READ_NAMES = {
    "read",
    "read_file",
    "view_image",
    "open_file",
    "open",
    "cat",
}

_WRITE_NAMES = {
    "write",
    "write_file",
    "create_file",
    "create",
}

_EDIT_NAMES = {
    "edit",
    "edit_file",
    "apply_patch",
    "patch",
    "update_file",
    "str_replace",
    "str_replace_editor",
}

_NETWORK_NAMES = {
    "web",
    "webfetch",
    "web_fetch",
    "websearch",
    "web_search",
    "search",
    "fetch",
    "http",
    "http_request",
    "network",
    "browser",
    "open_url",
}

_TARGET_KEYS = (
    "file_path",
    "filepath",
    "path",
    "notebook_path",
    "cmd",
    "command",
    "url",
    "query",
    "pattern",
    "q",
    "reason",
    "description",
    "prompt",
)

# Metadata keys that must not be mistaken for a resource target when scanning
# an otherwise unknown record.
_TARGET_METADATA_KEYS = {
    "type",
    "id",
    "call_id",
    "status",
    "name",
    "source",
    "role",
    "kind",
    "process_id",
    "item_id",
    "server",
    "tool",
}


@dataclass
class IngestReport:
    """Counters for one ingestion pass."""

    files_seen: int = 0
    files_ingested: int = 0
    files_skipped: int = 0
    files_failed: int = 0
    events_written: int = 0
    events_existing: int = 0
    unknown_records: int = 0
    sessions: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "files_seen": self.files_seen,
            "files_ingested": self.files_ingested,
            "files_skipped": self.files_skipped,
            "files_failed": self.files_failed,
            "events_written": self.events_written,
            "events_existing": self.events_existing,
            "unknown_records": self.unknown_records,
            "sessions": self.sessions,
            "errors": self.errors,
        }


@dataclass
class DecodedSession:
    path: Path
    session_id: str
    records: list[dict[str, Any]]
    default_timestamp: str
    unknown_records: int = 0


def sessions_dir(path: Optional[os.PathLike[str] | str] = None) -> Path:
    return Path(path).expanduser() if path is not None else DEFAULT_SESSIONS_DIR


def cursor_path(home: Optional[os.PathLike[str] | str] = None) -> Path:
    return event_schema.limitless_home(home) / INGEST_DIRNAME / CURSOR_FILENAME


def session_event_path(
    session_id: str,
    home: Optional[os.PathLike[str] | str] = None,
) -> Path:
    stem = event_schema.safe_agent_filename(session_id)
    return event_schema.events_dir(home) / f"{AGENT_ID}-{stem}.jsonl"


def iter_session_files(path: Optional[os.PathLike[str] | str] = None) -> list[Path]:
    """Return rollout files under *path*, newest path order for determinism."""

    root = sessions_dir(path)

    if not root.exists():
        return []

    files: list[Path] = []

    for candidate in root.rglob("*"):
        if not candidate.is_file():
            continue

        name = candidate.name.lower()

        if name.endswith(".jsonl.zst") or name.endswith(".jsonl"):
            files.append(candidate)

    return sorted(files, key=lambda item: str(item).lower())


def session_id_from_filename(path: os.PathLike[str] | str) -> str:
    name = Path(path).name
    match = _UUID_RE.search(name)

    if match:
        return match.group(1)

    stem = name

    for suffix in (".jsonl.zst", ".jsonl"):
        if stem.lower().endswith(suffix):
            stem = stem[: -len(suffix)]
            break

    return stem or "unknown-session"


def decode_session_bytes(path: os.PathLike[str] | str) -> bytes:
    """Return the decompressed JSONL bytes for one rollout file."""

    file_path = Path(path)
    raw = file_path.read_bytes()

    if file_path.name.lower().endswith(".zst"):
        import zstandard

        return zstandard.ZstdDecompressor().decompress(raw)

    return raw


def _parse_jsonl(raw: bytes) -> tuple[list[dict[str, Any]], int]:
    text = raw.decode("utf-8", errors="replace")
    records: list[dict[str, Any]] = []
    malformed = 0

    for line in text.splitlines():
        line = line.strip()

        if not line:
            continue

        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue

        if isinstance(record, dict):
            records.append(record)
        else:
            malformed += 1

    return records, malformed


def _iso_timestamp(value: Any, fallback: str) -> str:
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))

            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)

            return parsed.astimezone(timezone.utc).isoformat()
        except ValueError:
            pass

    return fallback


def _file_timestamp(path: Path) -> str:
    try:
        return datetime.fromtimestamp(
            path.stat().st_mtime, tz=timezone.utc
        ).isoformat()
    except OSError:
        return event_schema.utc_now()


def load_session(path: os.PathLike[str] | str) -> DecodedSession:
    """Decode one rollout file and resolve its session id.

    Raises the underlying decode/OS error; :func:`ingest_file` turns that into a
    recorded, non-fatal failure.
    """

    file_path = Path(path)
    raw = decode_session_bytes(file_path)
    records, malformed = _parse_jsonl(raw)
    default_timestamp = _file_timestamp(file_path)
    session_id: Optional[str] = None

    for record in records:
        payload = record.get("payload")

        if record.get("type") != "session_meta" or not isinstance(payload, dict):
            continue

        candidate = payload.get("session_id") or payload.get("id")

        if isinstance(candidate, str) and candidate.strip():
            session_id = candidate.strip()
            break

    if not session_id:
        session_id = session_id_from_filename(file_path)

    unknown = malformed

    for record in records:
        record_type = record.get("type")

        if record_type not in {
            "session_meta",
            "response_item",
            "event_msg",
            "turn_context",
            "token_usage_record",
            "world_state",
        }:
            unknown += 1

    return DecodedSession(
        path=file_path,
        session_id=session_id,
        records=records,
        default_timestamp=default_timestamp,
        unknown_records=unknown,
    )


def make_event_id(session_id: str, ordinal: int, subindex: int = 0) -> str:
    digest = hashlib.sha256(
        f"{AGENT_ID}\0{session_id}\0{ordinal}\0{subindex}".encode("utf-8")
    ).hexdigest()
    return f"{AGENT_ID}-{digest[:32]}"


def _first_text(value: Any, keys: Iterable[str] = _TARGET_KEYS) -> Optional[str]:
    if isinstance(value, str):
        return value.strip() or None

    if not isinstance(value, dict):
        return None

    for key in keys:
        item = value.get(key)

        if isinstance(item, str) and item.strip():
            return item.strip()

    for key, item in value.items():
        if key in _TARGET_METADATA_KEYS:
            continue

        found = _first_text(item, keys)

        if found:
            return found

    return None


def _stringify_target(value: Any) -> Optional[str]:
    if value is None:
        return None

    if isinstance(value, str):
        return value.strip() or None

    if isinstance(value, (list, tuple)):
        parts = [str(item) for item in value if str(item).strip()]
        return " ".join(parts) or None

    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)

    return str(value)


def _parse_arguments(raw: Any) -> Any:
    if isinstance(raw, str):
        text = raw.strip()

        if not text:
            return {}

        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text

    return raw


def _patch_operations(text: str) -> list[tuple[str, str]]:
    """Extract ``(action, path)`` from an apply_patch payload."""

    operations: list[tuple[str, str]] = []

    for match in re.finditer(
        r"^\*\*\* (Add|Update|Delete) File:\s*(.+?)\s*$",
        text,
        re.MULTILINE,
    ):
        verb = match.group(1).lower()
        path = match.group(2).strip()
        action = "WRITE" if verb == "add" else "EDIT"
        operations.append((action, path))

    return operations


def _tool_action_from_name(name: str) -> str:
    key = str(name or "").strip().lower()
    base = key.split("__")[-1]

    if key in _SHELL_NAMES or base in _SHELL_NAMES:
        return "RUN_COMMAND"

    if key in _READ_NAMES or base in _READ_NAMES:
        return "READ"

    if key in _WRITE_NAMES or base in _WRITE_NAMES:
        return "WRITE"

    if key in _EDIT_NAMES or base in _EDIT_NAMES:
        return "EDIT"

    if key in _NETWORK_NAMES or base in _NETWORK_NAMES:
        return "NETWORK"

    if any(part in key for part in ("web", "search", "fetch")):
        return "NETWORK"

    return "TOOL"


def _embedded_exec_calls(text: str) -> list[tuple[str, Any]]:
    """Find ``tools.<name>(...)`` invocations inside a Codex ``exec`` input."""

    calls: list[tuple[str, Any]] = []

    for match in re.finditer(r"tools\.([A-Za-z0-9_]+)\s*\(", text):
        start = match.start()
        open_paren = text.find("(", start)
        depth = 0
        end = open_paren

        for index in range(open_paren, len(text)):
            char = text[index]

            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1

                if depth == 0:
                    end = index
                    break

        argument_text = text[open_paren + 1 : end]

        # The embedded argument object is JavaScript, not strict JSON.  Keep
        # the raw text for details and use targeted extraction for the target.
        calls.append((match.group(1), argument_text))

    return calls


def _value_after(text: str, key: str) -> Optional[str]:
    match = re.search(
        rf"[\"']?{re.escape(key)}[\"']?\s*:\s*"
        r"(?:\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'|([^,}\)\s]+))",
        text,
    )

    if not match:
        return None

    value = next((group for group in match.groups() if group is not None), "")
    return value.replace("\\n", " ").replace("\\\"", '"').strip() or None


def _map_embedded_exec(
    text: str,
    *,
    ordinal: int,
    payload: dict[str, Any],
    default_timestamp: str,
    session_id: str,
) -> list[Any]:
    events: list[Any] = []

    # Depending on how the transcript was serialized, patch newlines may be
    # real newlines or literal ``\n`` escape sequences.
    patch_ops = _patch_operations(text.replace("\\n", "\n"))

    if patch_ops:
        for index, (action, path) in enumerate(patch_ops):
            events.append(
                _make_event(
                    session_id=session_id,
                    ordinal=ordinal,
                    subindex=index,
                    timestamp=default_timestamp,
                    action=action,
                    target=path,
                    details={
                        "raw_type": "apply_patch",
                        "source": "response_item",
                        "call_id": payload.get("call_id") or payload.get("id"),
                        "status": payload.get("status"),
                        "patch": text,
                    },
                )
            )

        return events

    calls = _embedded_exec_calls(text)

    for index, (name, argument_text) in enumerate(calls):
        action = _tool_action_from_name(name)
        target: Optional[str] = None

        if action == "RUN_COMMAND":
            target = _value_after(argument_text, "cmd") or _value_after(
                argument_text, "command"
            )
        elif action == "READ":
            target = _value_after(argument_text, "path")
        elif action == "NETWORK":
            target = (
                _value_after(argument_text, "query")
                or _value_after(argument_text, "q")
                or _value_after(argument_text, "url")
            )
        else:
            target = (
                _value_after(argument_text, "reason")
                or _value_after(argument_text, "description")
                or _value_after(argument_text, "threadId")
            )

        events.append(
            _make_event(
                session_id=session_id,
                ordinal=ordinal,
                subindex=index,
                timestamp=default_timestamp,
                action=action,
                target=target,
                details={
                    "raw_type": name,
                    "source": "response_item",
                    "call_id": payload.get("call_id") or payload.get("id"),
                    "status": payload.get("status"),
                    "input": argument_text,
                },
            )
        )

    if not events:
        events.append(
            _make_event(
                session_id=session_id,
                ordinal=ordinal,
                subindex=0,
                timestamp=default_timestamp,
                action="TOOL",
                target=None,
                details={
                    "raw_type": payload.get("name") or "exec",
                    "source": "response_item",
                    "call_id": payload.get("call_id") or payload.get("id"),
                    "status": payload.get("status"),
                    "input": text,
                },
            )
        )

    return events


def _map_response_item(
    payload: dict[str, Any],
    *,
    ordinal: int,
    default_timestamp: str,
    session_id: str,
) -> list[Any]:
    payload_type = payload.get("type")
    name = str(payload.get("name") or payload.get("tool") or payload_type or "tool")
    raw_input = payload.get("arguments")

    if raw_input is None:
        raw_input = payload.get("input")

    if raw_input is None:
        raw_input = payload.get("action")

    parsed = _parse_arguments(raw_input)

    if str(name).lower() == "exec" and isinstance(parsed, str):
        return _map_embedded_exec(
            parsed,
            ordinal=ordinal,
            payload=payload,
            default_timestamp=default_timestamp,
            session_id=session_id,
        )

    patch_text: Optional[str] = None

    if isinstance(parsed, str) and "*** Begin Patch" in parsed:
        patch_text = parsed
    elif isinstance(parsed, dict):
        for key in ("patch", "input", "content"):
            candidate = parsed.get(key)

            if isinstance(candidate, str) and "*** Begin Patch" in candidate:
                patch_text = candidate
                break

    if patch_text:
        operations = _patch_operations(patch_text.replace("\\n", "\n"))

        if operations:
            return [
                _make_event(
                    session_id=session_id,
                    ordinal=ordinal,
                    subindex=index,
                    timestamp=default_timestamp,
                    action=action,
                    target=path,
                    details={
                        "raw_type": name,
                        "source": "response_item",
                        "call_id": payload.get("call_id") or payload.get("id"),
                        "status": payload.get("status"),
                        "patch": patch_text,
                    },
                )
                for index, (action, path) in enumerate(operations)
            ]

    action = _tool_action_from_name(name)

    if action == "RUN_COMMAND":
        target = _stringify_target(
            parsed.get("cmd")
            if isinstance(parsed, dict)
            else None
        ) or _stringify_target(
            parsed.get("command") if isinstance(parsed, dict) else parsed
        )
    else:
        target = _first_text(parsed)

    return [
        _make_event(
            session_id=session_id,
            ordinal=ordinal,
            subindex=0,
            timestamp=default_timestamp,
            action=action,
            target=target,
            details={
                "raw_type": name,
                "source": "response_item",
                "call_id": payload.get("call_id") or payload.get("id"),
                "status": payload.get("status"),
                "input": parsed,
            },
        )
    ]


def _map_item_completed(
    item: dict[str, Any],
    *,
    ordinal: int,
    default_timestamp: str,
    session_id: str,
) -> list[Any]:
    item_type = str(item.get("type") or "")
    item_id = item.get("id")

    if item_type == "CommandExecution":
        command = _stringify_target(item.get("command"))
        return [
            _make_event(
                session_id=session_id,
                ordinal=ordinal,
                subindex=0,
                timestamp=default_timestamp,
                action="RUN_COMMAND",
                target=command,
                details={
                    "raw_type": item_type,
                    "source": "event_msg",
                    "item_id": item_id,
                    "cwd": item.get("cwd"),
                    "parsed_cmd": item.get("parsed_cmd"),
                    "status": item.get("status"),
                    "exit_code": item.get("exit_code"),
                    "source_kind": item.get("source"),
                    "process_id": item.get("process_id"),
                },
            )
        ]

    if item_type == "FileChange":
        changes = item.get("changes")

        if not isinstance(changes, dict):
            return []

        events: list[Any] = []

        for index, (path, change) in enumerate(changes.items()):
            change_type = ""

            if isinstance(change, dict):
                change_type = str(change.get("type") or "").lower()

            action = "WRITE" if change_type in {"add", "create"} else "EDIT"
            details = {
                "raw_type": item_type,
                "source": "event_msg",
                "item_id": item_id,
                "change_type": change_type or "update",
                "status": item.get("status"),
            }

            if isinstance(change, dict) and isinstance(change.get("content"), str):
                details["content_length"] = len(change["content"])

            events.append(
                _make_event(
                    session_id=session_id,
                    ordinal=ordinal,
                    subindex=index,
                    timestamp=default_timestamp,
                    action=action,
                    target=str(path),
                    details=details,
                )
            )

        return events

    if item_type == "McpToolCall":
        server = str(item.get("server") or "")
        tool = str(item.get("tool") or "")
        raw_type = f"{server}.{tool}".strip(".")
        action = (
            "NETWORK"
            if any(part in raw_type.lower() for part in ("web", "search", "fetch"))
            else "TOOL"
        )
        return [
            _make_event(
                session_id=session_id,
                ordinal=ordinal,
                subindex=0,
                timestamp=default_timestamp,
                action=action,
                target=_first_text(item.get("arguments")) or raw_type or None,
                details={
                    "raw_type": raw_type or item_type,
                    "source": "event_msg",
                    "item_id": item_id,
                    "server": server or None,
                    "tool": tool or None,
                    "arguments": item.get("arguments"),
                    "status": item.get("status"),
                },
            )
        ]

    if item_type == "Extension":
        kind = str(item.get("kind") or "extension")
        query = item.get("query")

        if not isinstance(query, str) or not query.strip():
            action = item.get("action")
            query = _first_text(action) if isinstance(action, dict) else None

        return [
            _make_event(
                session_id=session_id,
                ordinal=ordinal,
                subindex=0,
                timestamp=default_timestamp,
                action="NETWORK",
                target=_stringify_target(query),
                details={
                    "raw_type": kind,
                    "source": "event_msg",
                    "item_id": item_id,
                    "action": item.get("action"),
                    "result_count": len(item.get("results") or []),
                },
            )
        ]

    if item_type == "ImageView":
        return [
            _make_event(
                session_id=session_id,
                ordinal=ordinal,
                subindex=0,
                timestamp=default_timestamp,
                action="READ",
                target=_stringify_target(item.get("path")),
                details={
                    "raw_type": item_type,
                    "source": "event_msg",
                    "item_id": item_id,
                },
            )
        ]

    return []


def _make_event(
    *,
    session_id: str,
    ordinal: int,
    subindex: int,
    timestamp: str,
    action: str,
    target: Optional[str],
    details: dict[str, Any],
) -> Any:
    redacted_details = event_redaction.redact_sensitive_data(details)
    redacted_target = event_redaction.redact_sensitive_data(target)

    return event_schema.new_event(
        AGENT_ID,
        EVENT_TYPE,
        event_id=make_event_id(session_id, ordinal, subindex),
        timestamp=timestamp,
        session_id=session_id,
        action=action,
        target=redacted_target,
        enforced=False,
        details=redacted_details,
    )


def map_session(
    decoded: DecodedSession,
) -> tuple[list[Any], int]:
    """Map one decoded session to events and an unknown-record count."""

    events: list[Any] = []
    unknown = decoded.unknown_records
    structured_actions = False

    for record in decoded.records:
        payload = record.get("payload")

        if record.get("type") != "event_msg" or not isinstance(payload, dict):
            continue

        if payload.get("type") != "item_completed":
            continue

        item = payload.get("item")

        if isinstance(item, dict) and item.get("type") in _STRUCTURED_ACTION_ITEMS:
            structured_actions = True
            break

    for ordinal, record in enumerate(decoded.records):
        record_type = record.get("type")
        payload = record.get("payload")
        timestamp = _iso_timestamp(
            record.get("timestamp"), decoded.default_timestamp
        )

        if not isinstance(payload, dict):
            continue

        if record_type == "response_item":
            payload_type = payload.get("type")

            if payload_type in _CALL_TYPES:
                if structured_actions:
                    # The matching structured item carries exact metadata and
                    # is emitted below; do not double-count the raw call.
                    continue

                events.extend(
                    _map_response_item(
                        payload,
                        ordinal=ordinal,
                        default_timestamp=timestamp,
                        session_id=decoded.session_id,
                    )
                )
            elif payload_type not in _NON_ACTION_RESPONSE_TYPES:
                # An unrecognized nested tool record is still surfaced, but as
                # TOOL with its raw type, so it is never mistaken for a read or
                # a shell command.  Top-level unknown records remain skipped.
                unknown += 1

                if not structured_actions:
                    events.append(
                        _make_event(
                            session_id=decoded.session_id,
                            ordinal=ordinal,
                            subindex=0,
                            timestamp=timestamp,
                            action="TOOL",
                            target=_first_text(payload),
                            details={
                                "raw_type": payload_type or "unknown",
                                "source": "response_item",
                                "payload": payload,
                            },
                        )
                    )

        elif record_type == "event_msg":
            if payload.get("type") != "item_completed":
                continue

            item = payload.get("item")

            if not isinstance(item, dict):
                continue

            item_type = item.get("type")

            if item_type in _STRUCTURED_ACTION_ITEMS:
                events.extend(
                    _map_item_completed(
                        item,
                        ordinal=ordinal,
                        default_timestamp=timestamp,
                        session_id=decoded.session_id,
                    )
                )
            elif item_type not in _NON_ACTION_ITEM_TYPES:
                unknown += 1
                events.append(
                    _make_event(
                        session_id=decoded.session_id,
                        ordinal=ordinal,
                        subindex=0,
                        timestamp=timestamp,
                        action="TOOL",
                        target=_first_text(item),
                        details={
                            "raw_type": item_type or "unknown",
                            "source": "event_msg",
                            "item_id": item.get("id"),
                            "item": item,
                        },
                    )
                )

        # Unknown top-level record types were already counted by load_session.

    return events, unknown


def _existing_event_ids(path: Path) -> set[str]:
    if not path.exists():
        return set()

    ids: set[str] = set()

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ids

    for line in text.splitlines():
        line = line.strip()

        if not line:
            continue

        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue

        if isinstance(record, dict) and isinstance(record.get("event_id"), str):
            ids.add(record["event_id"])

    return ids


def ingest_file(
    path: os.PathLike[str] | str,
    *,
    home: Optional[os.PathLike[str] | str] = None,
) -> tuple[int, int, int, str]:
    """Ingest one rollout file.

    Returns ``(written, existing, unknown_records, session_id)``.  Decode and
    parse failures raise only to :func:`run_codex_ingest`, which records them.
    """

    decoded = load_session(path)
    events, unknown = map_session(decoded)
    output_path = session_event_path(decoded.session_id, home=home)
    existing_ids = _existing_event_ids(output_path)
    written = 0
    already = 0

    for event in events:
        if event.event_id in existing_ids:
            already += 1
            continue

        event_schema.append_event(event, path=output_path)
        existing_ids.add(event.event_id)
        written += 1

    return written, already, unknown, decoded.session_id


def load_cursor(home: Optional[os.PathLike[str] | str] = None) -> dict[str, Any]:
    path = cursor_path(home)

    if not path.exists():
        return {"version": CURSOR_VERSION, "files": {}}

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return {"version": CURSOR_VERSION, "files": {}}

    if not isinstance(payload, dict):
        return {"version": CURSOR_VERSION, "files": {}}

    files = payload.get("files")

    if not isinstance(files, dict):
        files = {}

    return {"version": CURSOR_VERSION, "files": files}


def save_cursor(
    cursor: dict[str, Any],
    home: Optional[os.PathLike[str] | str] = None,
) -> Path:
    path = cursor_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f"{path.name}.tmp")
    temp.write_text(
        json.dumps(cursor, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temp, path)
    return path


def _file_key(path: Path) -> str:
    try:
        return str(path.resolve())
    except OSError:
        return str(path.absolute())


def _stat_key(path: Path) -> tuple[int, int]:
    stat = path.stat()
    return stat.st_size, stat.st_mtime_ns


def run_codex_ingest(
    *,
    sessions: Optional[os.PathLike[str] | str] = None,
    home: Optional[os.PathLike[str] | str] = None,
    fresh: bool = False,
) -> IngestReport:
    """Run one ingestion pass and persist the cursor."""

    report = IngestReport()
    cursor = load_cursor(home)
    files = iter_session_files(sessions)
    report.files_seen = len(files)

    for path in files:
        key = _file_key(path)

        try:
            size, mtime_ns = _stat_key(path)
        except OSError as exc:
            report.files_failed += 1
            report.errors.append(f"{path}: {type(exc).__name__}")
            continue

        entry = cursor["files"].get(key)

        if (
            not fresh
            and isinstance(entry, dict)
            and entry.get("size") == size
            and entry.get("mtime_ns") == mtime_ns
        ):
            report.files_skipped += 1
            continue

        try:
            written, existing, unknown, session_id = ingest_file(path, home=home)
        except Exception as exc:  # noqa: BLE001 - a bad file must not stop a pass
            report.files_failed += 1
            report.errors.append(f"{path}: {type(exc).__name__}: {exc}")
            cursor["files"][key] = {
                "size": size,
                "mtime_ns": mtime_ns,
                "error": f"{type(exc).__name__}: {exc}",
            }
            continue

        report.files_ingested += 1
        report.events_written += written
        report.events_existing += existing
        report.unknown_records += unknown

        if session_id not in report.sessions:
            report.sessions.append(session_id)

        cursor["files"][key] = {
            "size": size,
            "mtime_ns": mtime_ns,
            "session_id": session_id,
            "events": written,
        }

    save_cursor(cursor, home=home)
    return report


def watch_codex(
    *,
    sessions: Optional[os.PathLike[str] | str] = None,
    home: Optional[os.PathLike[str] | str] = None,
    fresh: bool = False,
    interval: float = WATCH_INTERVAL_SECONDS,
    on_report: Optional[Any] = None,
) -> None:
    """Poll the Codex session tree forever (until interrupted)."""

    while True:
        report = run_codex_ingest(sessions=sessions, home=home, fresh=fresh)

        if on_report is not None:
            on_report(report)

        fresh = False
        time.sleep(interval)
