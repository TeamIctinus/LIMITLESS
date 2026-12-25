"""Claude Code ``PostToolUse`` hook that records a LIMITLESS agent event.

Claude Code sends one JSON object on stdin.  This script maps it to the
canonical :class:`event_schema.AgentEvent`, writes it with
``event_schema.append_event()``, and always exits 0.  It is observe-only:
``enforced`` is always ``False`` and nothing is ever blocked here.

The hook must be safe to invoke with an absolute Python path from any working
directory, so it adds the repository root to ``sys.path`` before importing the
project modules.  It writes nothing to stdout because Claude Code may feed hook
stdout back to the model.  Any failure produces at most one stderr line.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Optional

AGENT_ID = "claude-code"
EVENT_TYPE = "tool_call"

# Only the tools named in the Phase 1 specification are mapped; anything else
# becomes TOOL so an unknown tool is never silently treated as a file read.
TOOL_ACTIONS = {
    "bash": "RUN_COMMAND",
    "read": "READ",
    "edit": "EDIT",
    "write": "WRITE",
    "webfetch": "NETWORK",
    "websearch": "NETWORK",
}

_FILE_KEYS = ("file_path", "path", "notebook_path")
_DEFAULT_TARGET_KEYS = (
    "file_path",
    "path",
    "url",
    "command",
    "query",
    "pattern",
)


def _project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _read_payload_text() -> str:
    stream = getattr(sys.stdin, "buffer", None)

    if stream is not None:
        raw = stream.read()

        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace")

        return str(raw)

    return sys.stdin.read()


def _text_value(mapping: dict[str, Any], keys: tuple[str, ...]) -> Optional[str]:
    for key in keys:
        value = mapping.get(key)

        if isinstance(value, str):
            text = value.strip()

            if text:
                return text

    return None


def extract_target(tool_name: str, tool_input: Any) -> Optional[str]:
    """Return the single best target for a Claude Code tool invocation."""

    if not isinstance(tool_input, dict):
        return None

    tool_key = str(tool_name or "").strip().lower()

    if tool_key == "bash":
        return _text_value(tool_input, ("command",))

    if tool_key in {"read", "edit", "write"}:
        return _text_value(tool_input, _FILE_KEYS)

    if tool_key == "webfetch":
        return _text_value(tool_input, ("url",))

    if tool_key == "websearch":
        return _text_value(tool_input, ("query",))

    return _text_value(tool_input, _DEFAULT_TARGET_KEYS)


def _details(payload: dict[str, Any], tool_name: str, tool_input: Any) -> dict[str, Any]:
    details: dict[str, Any] = {
        "tool_name": tool_name,
        "tool_input": tool_input if isinstance(tool_input, dict) else {},
    }

    # Keep the other documented PostToolUse fields for later analysis without
    # making the mapping depend on them.
    for key in (
        "tool_response",
        "tool_use_id",
        "cwd",
        "transcript_path",
        "permission_mode",
        "hook_event_name",
    ):
        if key in payload:
            details[key] = payload[key]

    return details


def build_event(payload: Any) -> Any:
    """Map a decoded PostToolUse payload to an ``AgentEvent``.

    Returns ``None`` when the payload is not a usable PostToolUse object.
    """

    if not isinstance(payload, dict):
        return None

    hook_event = payload.get("hook_event_name")

    if (
        isinstance(hook_event, str)
        and hook_event.strip()
        and hook_event.strip() != "PostToolUse"
    ):
        return None

    tool_name = str(payload.get("tool_name") or "").strip()

    if not tool_name:
        return None

    tool_input = payload.get("tool_input")
    action = TOOL_ACTIONS.get(tool_name.lower(), "TOOL")
    target = extract_target(tool_name, tool_input)
    details = _details(payload, tool_name, tool_input)

    import event_redaction
    import event_schema

    # Never persist credentials that appeared in a command, tool input, or
    # tool response.  Redaction is applied to the detail payload that is about
    # to be written, not just when it is displayed.
    details = event_redaction.redact_sensitive_data(details)
    target = event_redaction.redact_sensitive_data(target)

    decision = None
    risk = None
    reason = None

    if target:
        try:
            import rules_engine

            decision, risk, reason, matched_pattern = rules_engine.decide_action(
                action,
                target,
                project_dir=payload.get("cwd"),
                agent_id=AGENT_ID,
            )
            details["matched_pattern"] = matched_pattern or None
        except BaseException:
            # Observe-only: a policy failure must not lose the event or make
            # the hook noisy.
            decision = None
            risk = None
            reason = None

    session_id = payload.get("session_id")
    session_id = str(session_id).strip() if session_id is not None else None

    if reason:
        reason = event_redaction.redact_sensitive_data(reason)

    return event_schema.new_event(
        AGENT_ID,
        EVENT_TYPE,
        session_id=session_id or None,
        action=action,
        target=target,
        decision=decision,
        risk=risk,
        reason=reason,
        enforced=False,
        details=details,
    )


def run(payload_text: Optional[str] = None) -> Optional[Path]:
    """Process one payload and return the written path, or ``None``."""

    if str(_project_root()) not in sys.path:
        sys.path.insert(0, str(_project_root()))

    text = _read_payload_text() if payload_text is None else payload_text

    if not text or not text.strip():
        return None

    payload = json.loads(text)
    event = build_event(payload)

    if event is None:
        return None

    import event_schema

    return event_schema.append_event(event)


def main() -> int:
    try:
        run()
    except BaseException as exc:  # noqa: BLE001 - the hook must always exit 0
        try:
            print(
                f"limitless claude-code hook: {type(exc).__name__}",
                file=sys.stderr,
            )
        except BaseException:
            pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
