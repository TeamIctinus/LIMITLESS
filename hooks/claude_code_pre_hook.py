"""Claude Code ``PreToolUse`` hook that can deny a tool call.

It evaluates the action against the shared :mod:`enforcement` gate and, only
when the gate denies, writes a LIMITLESS event and prints the documented
``permissionDecision: "deny"`` JSON on stdout.  Allowed calls print nothing and
exit 0.  The hook itself always exits 0: the gate owns fail-closed behaviour,
and an unexpected hook crash must not wedge Claude Code (it logs one stderr
line instead).

Mapping and target extraction are shared with the PostToolUse hook so the two
hooks cannot drift.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Optional

AGENT_ID = "claude-code"
EVENT_TYPE = "tool_call"


def _hooks_dir() -> Path:
    return Path(__file__).resolve().parent


def _project_root() -> Path:
    return _hooks_dir().parent


def _ensure_paths() -> None:
    for path in (str(_project_root()), str(_hooks_dir())):
        if path not in sys.path:
            sys.path.insert(0, path)


def _read_payload_text() -> str:
    stream = getattr(sys.stdin, "buffer", None)

    if stream is not None:
        raw = stream.read()

        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace")

        return str(raw)

    return sys.stdin.read()


def _session_id(payload: dict[str, Any]) -> Optional[str]:
    value = payload.get("session_id")

    if value is None:
        return None

    text = str(value).strip()
    return text or None


def _record_denial(
    payload: dict[str, Any],
    *,
    action: str,
    tool_name: str,
    target: Optional[str],
    decision: Any,
) -> None:
    import event_redaction
    import event_schema

    tool_input = payload.get("tool_input")
    details = {
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_input": tool_input if isinstance(tool_input, dict) else {},
        "tool_use_id": payload.get("tool_use_id"),
        "cwd": payload.get("cwd"),
        "permission_mode": payload.get("permission_mode"),
        "matched_pattern": decision.matched_pattern,
        "policy_mode": decision.mode,
    }
    details = event_redaction.redact_sensitive_data(details)
    target = event_redaction.redact_sensitive_data(target)
    reason = event_redaction.redact_sensitive_data(
        decision.reason or "Blocked by LIMITLESS policy"
    )

    try:
        event = event_schema.new_event(
            AGENT_ID,
            EVENT_TYPE,
            session_id=_session_id(payload),
            action=action,
            target=target,
            decision=decision.decision,
            risk=decision.risk,
            reason=reason,
            enforced=True,
            details=details,
        )
        event_schema.append_event(event)
    except Exception:  # noqa: BLE001 - a denied call still needs its deny JSON
        pass


def build_decision(payload: Any) -> Optional[dict[str, Any]]:
    """Return the deny payload, or ``None`` when the call may proceed."""

    if not isinstance(payload, dict):
        return None

    hook_event = payload.get("hook_event_name")

    if (
        isinstance(hook_event, str)
        and hook_event.strip()
        and hook_event.strip() != "PreToolUse"
    ):
        return None

    tool_name = str(payload.get("tool_name") or "").strip()

    if not tool_name:
        return None

    import claude_code_hook
    import enforcement

    action = claude_code_hook.TOOL_ACTIONS.get(tool_name.lower(), "TOOL")

    # Only policy-mapped actions are gated; an unmapped tool is never treated
    # as a file read and never blocked by accident.
    if action == "TOOL":
        return None

    target = claude_code_hook.extract_target(
        tool_name, payload.get("tool_input")
    )
    decision = enforcement.gate(
        action,
        target,
        project_dir=payload.get("cwd"),
        agent_id=AGENT_ID,
    )

    if decision.allowed:
        return None

    reason = decision.reason or "Blocked by LIMITLESS policy"
    _record_denial(
        payload,
        action=action,
        tool_name=tool_name,
        target=target,
        decision=decision,
    )

    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def run(payload_text: Optional[str] = None) -> Optional[dict[str, Any]]:
    _ensure_paths()
    text = _read_payload_text() if payload_text is None else payload_text

    if not text or not text.strip():
        return None

    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None

    decision = build_decision(payload)

    if decision is not None:
        sys.stdout.write(json.dumps(decision) + "\n")
        sys.stdout.flush()

    return decision


def main() -> int:
    try:
        run()
    except BaseException as exc:  # noqa: BLE001 - the hook must always exit 0
        try:
            print(
                f"limitless claude-code pre-hook: {type(exc).__name__}",
                file=sys.stderr,
            )
        except BaseException:
            pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
