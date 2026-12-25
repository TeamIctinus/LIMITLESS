"""Canonical agent-event schema and per-agent JSONL storage.

This module is deliberately standalone: it imports only the standard library
and ``pydantic``.  It must not depend on the sandbox runtime, the policy engine,
or the rules engine so that event producers and the dashboard can share one
schema without pulling in the rest of the project.

Events live under ``<LIMITLESS_HOME>/events/<agent>.jsonl``.  ``LIMITLESS_HOME``
defaults to ``~/.limitless``.  Each line is one JSON object.
"""

from __future__ import annotations

import json
import os
import re
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = 1
DEFAULT_LIMITLESS_HOME = Path.home() / ".limitless"
EVENTS_DIRNAME = "events"
DEFAULT_AGENT_ID = "default"

_SAFE_AGENT_CHARS = re.compile(r"[^A-Za-z0-9._-]+")


class AgentEvent(BaseModel):
    """One auditable agent event.

    ``extra="allow"`` keeps forward compatibility: producers may add fields
    without breaking older consumers.  The core fields below are the contract
    the dashboard relies on.
    """

    model_config = ConfigDict(extra="allow", frozen=True)

    schema_version: int = SCHEMA_VERSION
    event_id: str
    timestamp: str
    agent_id: str
    event_type: str = "event"
    session_id: Optional[str] = None
    action: Optional[str] = None
    target: Optional[str] = None
    decision: Optional[str] = None
    risk: Optional[str] = None
    reason: Optional[str] = None
    enforced: bool = False
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("event_id")
    @classmethod
    def _validate_event_id(cls, value: str) -> str:
        text = str(value or "").strip()

        if not text:
            raise ValueError("event_id must not be empty")

        return text

    @field_validator("agent_id")
    @classmethod
    def _validate_agent_id(cls, value: str) -> str:
        text = str(value or "").strip()

        if not text:
            raise ValueError("agent_id must not be empty")

        if "/" in text or "\\" in text or "\x00" in text:
            raise ValueError("agent_id must not contain path separators")

        if text in {".", ".."}:
            raise ValueError("agent_id must be a usable file name")

        return text

    @field_validator("timestamp")
    @classmethod
    def _normalize_timestamp(cls, value: str) -> str:
        text = str(value or "").strip()

        if not text:
            raise ValueError("timestamp must not be empty")

        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"invalid timestamp: {text!r}") from exc

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc).isoformat()

    @field_validator("event_type")
    @classmethod
    def _normalize_event_type(cls, value: str) -> str:
        text = str(value or "").strip()
        return text or "event"

    @field_validator("session_id", "target", "reason", mode="before")
    @classmethod
    def _strip_optional_text(cls, value: Any) -> Any:
        if value is None:
            return None

        text = str(value).strip()
        return text or None

    @field_validator("action")
    @classmethod
    def _normalize_action(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None

        text = str(value).strip().upper()
        return text or None

    @field_validator("decision")
    @classmethod
    def _normalize_decision(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None

        text = str(value).strip().upper()
        return text or None

    @field_validator("risk")
    @classmethod
    def _normalize_risk(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None

        text = str(value).strip().upper()
        return text or None

    @field_validator("details", mode="before")
    @classmethod
    def _validate_details(cls, value: Any) -> Any:
        if value is None:
            return {}

        if not isinstance(value, Mapping):
            raise ValueError("details must be a JSON object")

        return dict(value)


def limitless_home(home: Optional[os.PathLike[str] | str] = None) -> Path:
    """Return the LIMITLESS home directory.

    ``LIMITLESS_HOME`` is read at call time so tests and CLI subprocesses can
    point the store at a temporary directory.
    """

    if home is None:
        configured = os.environ.get("LIMITLESS_HOME")

        if configured:
            home = configured
        else:
            home = DEFAULT_LIMITLESS_HOME

    return Path(home).expanduser()


def events_dir(
    home: Optional[os.PathLike[str] | str] = None,
) -> Path:
    """Return ``<LIMITLESS_HOME>/events`` without creating it."""

    return limitless_home(home) / EVENTS_DIRNAME


def safe_agent_filename(agent_id: str) -> str:
    """Turn an agent id into a safe file stem.

    Path separators are rejected outright so an id can never escape the events
    directory.  Other characters that are awkward on Windows or in shell paths
    are collapsed to underscores.
    """

    text = str(agent_id or "").strip()

    if not text:
        raise ValueError("agent_id must not be empty")

    if "/" in text or "\\" in text or "\x00" in text:
        raise ValueError("agent_id must not contain path separators")

    if text in {".", ".."}:
        raise ValueError("agent_id must be a usable file name")

    stem = _SAFE_AGENT_CHARS.sub("_", text).strip(".")

    if not stem:
        raise ValueError("agent_id does not contain a usable file name")

    return stem


def agent_log_path(
    agent_id: str,
    home: Optional[os.PathLike[str] | str] = None,
) -> Path:
    """Return the per-agent JSONL path (the file is not created)."""

    return events_dir(home) / f"{safe_agent_filename(agent_id)}.jsonl"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_event(
    agent_id: str,
    event_type: str = "event",
    *,
    session_id: Optional[str] = None,
    action: Optional[str] = None,
    target: Optional[str] = None,
    decision: Optional[str] = None,
    risk: Optional[str] = None,
    reason: Optional[str] = None,
    enforced: bool = False,
    details: Optional[Mapping[str, Any]] = None,
    event_id: Optional[str] = None,
    timestamp: Optional[str] = None,
    **extra: Any,
) -> AgentEvent:
    """Build a validated event with a fresh id and timestamp by default.

    ``**extra`` is passed through to the model, whose ``extra="allow"`` policy
    keeps forward-compatible producer fields intact.
    """

    return AgentEvent(
        schema_version=SCHEMA_VERSION,
        event_id=event_id or str(uuid.uuid4()),
        timestamp=timestamp or utc_now(),
        agent_id=agent_id,
        event_type=event_type,
        session_id=session_id,
        action=action,
        target=target,
        decision=decision,
        risk=risk,
        reason=reason,
        enforced=enforced,
        details=details if details is not None else {},
        **extra,
    )


def parse_event(data: AgentEvent | Mapping[str, Any] | str | bytes) -> AgentEvent:
    """Validate an event from an object, a dict, or a JSON/JSONL string.

    Raises ``ValueError`` (including pydantic's ``ValidationError``) for
    malformed input.
    """

    if isinstance(data, AgentEvent):
        return data

    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("event is not valid UTF-8") from exc

        return parse_event(text)

    if isinstance(data, str):
        text = data.strip()

        if not text:
            raise ValueError("event is empty")

        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"event is not valid JSON: {exc}") from exc
    elif isinstance(data, Mapping):
        payload = dict(data)
    else:
        raise TypeError("event must be a mapping, JSON string, or AgentEvent")

    if not isinstance(payload, Mapping):
        raise ValueError("event JSON must be an object")

    return AgentEvent.model_validate(payload)


def redact_event(event: AgentEvent | Mapping[str, Any] | str) -> AgentEvent:
    """Return an event with likely secrets removed from free text fields.

    This is a defence-in-depth safety net for callers that build an event
    directly.  Producers still redact before construction so the object they
    log or print is already safe.
    """

    if not isinstance(event, AgentEvent):
        event = parse_event(event)

    import event_redaction

    details = event_redaction.redact_sensitive_data(event.details)
    target = event_redaction.redact_sensitive_data(event.target)
    reason = event_redaction.redact_sensitive_data(event.reason)

    if details == event.details and target == event.target and reason == event.reason:
        return event

    return event.model_copy(
        update={
            "details": details,
            "target": target,
            "reason": reason,
        }
    )


def append_event(
    event: AgentEvent | Mapping[str, Any] | str,
    *,
    home: Optional[os.PathLike[str] | str] = None,
    path: Optional[os.PathLike[str] | str] = None,
) -> Path:
    """Append one event to disk and return the path written.

    Likely secrets in ``details``, ``target``, and ``reason`` are redacted
    immediately before the write.  The write uses a single ``O_APPEND`` write
    so concurrent producers do not interleave a line.  Parent directories are
    created on demand.
    """

    if not isinstance(event, AgentEvent):
        event = parse_event(event)

    event = redact_event(event)

    target = (
        Path(path).expanduser()
        if path is not None
        else agent_log_path(event.agent_id, home=home)
    )
    target.parent.mkdir(parents=True, exist_ok=True)

    line = event.model_dump_json() + "\n"
    flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_BINARY", 0)
    descriptor = os.open(target, flags, 0o600)

    try:
        os.write(descriptor, line.encode("utf-8"))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

    return target


def to_dashboard_record(
    event: AgentEvent | Mapping[str, Any] | str,
) -> dict[str, Any]:
    """Map an event onto the dashboard's legacy record shape.

    The dashboard's existing helpers read ``security_decision``/``decision``,
    ``requested_target``/``target``, ``risk``, and ``details``.  Emitting those
    aliases keeps agent events flowing through the same filters, stats, CSV
    export, and SSE code paths as the legacy logs.
    """

    if not isinstance(event, AgentEvent):
        event = parse_event(event)

    details = dict(event.details or {})
    record = dict(event.model_extra or {})
    record.update(
        {
            "event_id": event.event_id,
            "schema_version": event.schema_version,
            "timestamp": event.timestamp,
            "agent_id": event.agent_id,
            "session_id": event.session_id,
            "event_type": event.event_type,
            "action": event.action,
            "target": event.target,
            "requested_target": event.target,
            "decision": event.decision,
            "security_decision": event.decision,
            "risk": event.risk,
            "reason": event.reason,
            "enforced": event.enforced,
            "resource_type": details.get("resource_type"),
            "matched_pattern": details.get("matched_pattern"),
            "details": details,
        }
    )
    return record
