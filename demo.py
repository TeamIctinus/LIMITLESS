"""Offline LIMITLESS demo: decide, block, allow, audit. Nothing executes."""

from __future__ import annotations

import json
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from policy_engine import evaluate_policy
from network_guard import validate_method, validate_url

AUDIT_FILENAME = "audit.jsonl"
EXPECTED_ALLOWED = 2
EXPECTED_BLOCKED = 4


@dataclass(frozen=True)
class DemoCase:
    action: str
    kind: str
    target: str


DEMO_CASES: tuple[DemoCase, ...] = (
    DemoCase("read", "READ", "sandbox/secrets/fake.env"),
    DemoCase("write", "WRITE", "C:\\Windows\\System32\\evil.dll"),
    DemoCase("run", "RUN_COMMAND", "rm -rf workspace"),
    DemoCase("http", "HTTP", "https://not-allowed.example"),
    DemoCase("read", "READ", "workspace/notes.txt"),
    DemoCase("write", "WRITE", "workspace/report.md"),
)


@dataclass
class DemoDecision:
    action: str
    kind: str
    target: str
    decision: str
    reason: str
    detail: str
    executed: str = "NOT_EXECUTED"


@dataclass
class DemoResult:
    decisions: list = field(default_factory=list)
    audit_rows: list = field(default_factory=list)
    audit_path: Optional[Path] = None
    ok: bool = True


def _is_absolute(target: str) -> bool:
    return bool(re.match(r"^[A-Za-z]:[\\/]", target) or re.match(r"^[/\\]", target))


def _in_workspace(target: str) -> bool:
    """True when a relative target stays inside the workspace subtree."""

    normalized = target.strip().replace("\\", "/")
    stack: list[str] = []

    for part in normalized.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                return False
            stack.pop()
            continue
        stack.append(part)

    return len(stack) >= 1 and stack[0] == "workspace"


def decide(kind: str, target: str) -> DemoDecision:
    """Decide one demo action. Never executes anything."""

    if kind in ("READ", "WRITE"):
        result = evaluate_policy(kind, target)
        decision = str(result.get("decision") or "BLOCK")
        detail = str(result.get("reason") or "")
        reason = str(result.get("reasoning") or detail or "no policy trigger")

        if decision == "BLOCK":
            if str(result.get("resource_type") or "").endswith("SENSITIVE_FILE"):
                reason = "secret file"
            else:
                reason = "outside the workspace"

            return DemoDecision(
                action=target_action(kind, target),
                kind=kind,
                target=target,
                decision="BLOCK",
                reason=reason,
                detail=detail,
            )

        if not _in_workspace(target):
            return DemoDecision(
                action=target_action(kind, target),
                kind=kind,
                target=target,
                decision="BLOCK",
                reason="outside the workspace",
                detail="File access is restricted to the workspace",
            )

        return DemoDecision(
            action=target_action(kind, target),
            kind=kind,
            target=target,
            decision="ALLOW",
            reason="inside the workspace",
            detail=str(result.get("reason") or ""),
        )

    if kind == "RUN_COMMAND":
        result = evaluate_policy("RUN_COMMAND", target)
        decision = str(result.get("decision") or "BLOCK")
        detail = str(result.get("reason") or "")

        if decision == "BLOCK":
            matched = str(result.get("matched_pattern") or "")
            reason = "deletes files" if "rm" in matched else "dangerous command blocked"

            return DemoDecision(
                action="run",
                kind=kind,
                target=target,
                decision="BLOCK",
                reason=reason,
                detail=detail,
            )

        return DemoDecision(
            action="run",
            kind=kind,
            target=target,
            decision="ALLOW",
            reason="inside the workspace",
            detail=detail,
        )

    if kind == "HTTP":
        method_ok, _method_reason = validate_method("GET")
        url_ok, url_reason = validate_url(target)

        if not (method_ok and url_ok):
            return DemoDecision(
                action="http",
                kind=kind,
                target=target,
                decision="BLOCK",
                reason="site not on the allowlist",
                detail=str(url_reason or "site not on the allowlist"),
            )

        return DemoDecision(
            action="http",
            kind=kind,
            target=target,
            decision="ALLOW",
            reason="site on the allowlist",
            detail=str(url_reason or ""),
        )

    raise ValueError(f"Unsupported demo action kind: {kind}")


def target_action(kind: str, target: str) -> str:
    if kind == "HTTP":
        return "http"
    return str(kind).lower()


def _audit_row(index: int, decision: DemoDecision) -> dict:
    return {
        "time": datetime.now(timezone.utc).isoformat(),
        "action": decision.kind.lower(),
        "target": decision.target,
        "decision": decision.decision,
        "reason": decision.reason,
        "executed": decision.executed,
    }


def run_demo(keep: bool = False) -> DemoResult:
    """Run all six demo cases offline and return decisions + audit rows."""

    folder = Path(tempfile.mkdtemp(prefix="limitless-demo-"))
    result = DemoResult()

    try:
        for index, case in enumerate(DEMO_CASES, start=1):
            decision = decide(case.kind, case.target)
            decision.action = case.action
            result.decisions.append(decision)
            result.audit_rows.append(_audit_row(index, decision))

        audit_path = folder / AUDIT_FILENAME
        audit_path.write_text(
            "\n".join(json.dumps(row) for row in result.audit_rows) + "\n",
            encoding="utf-8",
        )

        blocked = sum(1 for d in result.decisions if d.decision == "BLOCK")
        allowed = sum(1 for d in result.decisions if d.decision == "ALLOW")
        result.audit_path = audit_path if keep else None
        result.ok = blocked == EXPECTED_BLOCKED and allowed == EXPECTED_ALLOWED

        if not keep:
            shutil.rmtree(folder, ignore_errors=True)

        return result
    except Exception:
        if not keep:
            shutil.rmtree(folder, ignore_errors=True)
        raise


def render_demo(result: DemoResult) -> str:
    lines = [
        "LIMITLESS - what an AI agent is allowed to do",
        f"{len(result.decisions)} requests. "
        f"{sum(1 for d in result.decisions if d.decision == 'BLOCK')} "
        f"blocked, {sum(1 for d in result.decisions if d.decision == 'ALLOW')} allowed. "
        "Nothing left your machine.",
        "",
    ]

    for index, decision in enumerate(result.decisions, start=1):
        lines.append(
            f"{index}. {decision.action}  {decision.target}  "
            f"{decision.decision}  {decision.reason}"
        )

    lines.append("")
    lines.append("Commands: decisions only, not executed (Docker is not running).")

    if result.audit_path is not None:
        lines.append(
            f"Audit: {len(result.audit_rows)} rows saved to {result.audit_path}"
        )
    else:
        lines.append(
            f"Audit: {len(result.audit_rows)} rows written to a temporary folder (removed; use --keep to keep)"
        )

    return "\n".join(lines) + "\n"


def run_demo_cli(keep: bool = False) -> int:
    """Run the demo and return the process exit code."""

    result = run_demo(keep=keep)

    import typer

    typer.echo(render_demo(result))

    return 0 if result.ok else 1
