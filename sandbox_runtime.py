from __future__ import annotations

import json
import re
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

import rules_engine
from network_guard import network_request


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
SANDBOX_DIR = BASE_DIR / "sandbox"
WORKSPACE_DIR = SANDBOX_DIR / "workspace"
SECRETS_DIR = SANDBOX_DIR / "secrets"
RESTRICTED_DIR = SANDBOX_DIR / "restricted"

EVENT_LOG = BASE_DIR / "sandbox_events.jsonl"
SESSION_LOG = BASE_DIR / "sandbox_sessions.jsonl"
SECURITY_API = "http://127.0.0.1:8000/check"

DOCKER_IMAGE = "python:3.12-slim"
DOCKER_MEMORY = "128m"
DOCKER_CPUS = "0.5"
DOCKER_PIDS_LIMIT = "64"
DOCKER_TIMEOUT = 15
MAX_OUTPUT_CHARS = 12000
MAX_FILE_READ_CHARS = 30000
MAX_WRITE_CHARS = 100000


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    """Append one JSON record. Parent directory is created if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("a", encoding="utf-8") as handle:
        handle.write(
            json.dumps(
                record,
                ensure_ascii=False,
                default=str,
            )
            + "\n"
        )


# ============================================================
# SENSITIVE-DATA REDACTION
# ============================================================

REDACTED = "[REDACTED]"

# Mapping keys whose values are always sensitive (passwords, tokens, keys).
_SENSITIVE_KEY_PATTERN = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|credential|authorization|auth[_-]?header|cookie|"
    r"session[_-]?key)",
    re.IGNORECASE,
)

# Value patterns that look like credentials even when the key is generic.
_SENSITIVE_VALUE_PATTERNS = (
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b(api[_-]?key\s*[=:]\s*)[^\s,;\"']+"),
    re.compile(r"(?i)\b(password\s*[=:]\s*)[^\s,;\"']+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
)

# Keep the capture group for the "name: value" patterns so the label survives.
_CAPTURE_GROUP_PATTERNS = {0, 1, 2}


def redact_sensitive_data(value: Any) -> Any:
    """Return a copy of *value* with likely secrets replaced by ``[REDACTED]``.

    Works recursively over dicts, lists, tuples and strings.  Dictionary keys
    that look sensitive are redacted wholesale; string values are additionally
    scrubbed for common credential shapes (bearer tokens, API keys, passwords,
    AWS/GitHub token prefixes).  The original object is never mutated.
    """
    if isinstance(value, dict):
        redacted: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and _SENSITIVE_KEY_PATTERN.search(key):
                redacted[key] = REDACTED
            else:
                redacted[key] = redact_sensitive_data(item)
        return redacted

    if isinstance(value, list):
        return [redact_sensitive_data(item) for item in value]

    if isinstance(value, tuple):
        return tuple(redact_sensitive_data(item) for item in value)

    if isinstance(value, str):
        return _redact_string(value)

    return value


def _redact_string(value: str) -> str:
    redacted = value

    for index, pattern in enumerate(_SENSITIVE_VALUE_PATTERNS):
        if index in _CAPTURE_GROUP_PATTERNS and pattern.groups:
            redacted = pattern.sub(
                lambda match: f"{match.group(1)}{REDACTED}",
                redacted,
            )
        else:
            redacted = pattern.sub(REDACTED, redacted)

    return redacted


# ============================================================
# SANDBOX SETUP AND PATH SAFETY
# ============================================================

def setup_sandbox() -> None:
    WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)
    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    RESTRICTED_DIR.mkdir(parents=True, exist_ok=True)

    readme = WORKSPACE_DIR / "README.md"

    if not readme.exists():
        readme.write_text(
            "# AI Security Sandbox\n"
            "This is a harmless test workspace.\n",
            encoding="utf-8",
        )

    # Start the external isolation supervisor.  It watches the audit logs
    # from a daemon thread and force-stops containers for isolated agents.
    try:
        from isolation_supervisor import start_supervisor

        supervisor = start_supervisor()
        supervisor_state = "running" if supervisor.running else "inactive"
    except Exception as supervisor_error:  # noqa: BLE001
        supervisor_state = f"unavailable ({supervisor_error})"

    print("=" * 60)
    print("AI SECURITY SANDBOX")
    print("=" * 60)
    print(f"Sandbox: {SANDBOX_DIR}")
    print(f"Workspace: {WORKSPACE_DIR}")
    print("Command execution: constrained Docker container")
    print(f"Isolation supervisor: {supervisor_state}")
    print("Sandbox ready.")


def resolve_sandbox_path(target: str) -> Path:
    """
    Resolve a path and reject paths escaping the sandbox root.

    File tools are additionally restricted to WORKSPACE_DIR by
    resolve_workspace_path().
    """
    if not isinstance(target, str) or not target.strip():
        raise ValueError("A non-empty path is required")

    stripped = target.strip()
    # Treat backslashes as separators on every platform so a path behaves
    # the same when the runtime moves between Windows and POSIX hosts.
    normalized = stripped.replace("\\", "/")

    # Reject Windows absolute and UNC paths on every platform. On POSIX a
    # string such as "C:\\Windows\\System32" is otherwise a harmless-looking
    # relative filename instead of the escape it represents on Windows.
    if re.match(r"^[A-Za-z]:[\\/]", normalized) or normalized.startswith(("\\\\", "//")):
        raise ValueError("Path escapes sandbox boundary")

    candidate = (SANDBOX_DIR / normalized).resolve()
    sandbox_root = SANDBOX_DIR.resolve()

    try:
        candidate.relative_to(sandbox_root)
    except ValueError as exc:
        raise ValueError("Path escapes sandbox boundary") from exc

    return candidate


def resolve_workspace_path(target: str) -> Path:
    """Resolve a path and require its destination to be in workspace."""
    candidate = resolve_sandbox_path(target)
    workspace_root = WORKSPACE_DIR.resolve()

    try:
        candidate.relative_to(workspace_root)
    except ValueError as exc:
        raise ValueError(
            "File access is restricted to the workspace"
        ) from exc

    return candidate


# ============================================================
# SECURITY API
# ============================================================

def security_check(action: str, target: str) -> dict[str, Any]:
    response = requests.post(
        SECURITY_API,
        json={
            "action": action,
            "target": target,
        },
        timeout=5,
    )

    response.raise_for_status()
    result = response.json()

    if not isinstance(result, dict):
        raise ValueError(
            "Security API returned an invalid response"
        )

    decision = str(result.get("decision", "")).upper()

    if decision not in {"ALLOW", "BLOCK"}:
        raise ValueError(
            "Security API response is missing a valid decision"
        )

    return result


# ============================================================
# SESSION AND EVENT RECORDING
# ============================================================

class AgentSession:
    def __init__(self, agent_id: str):
        self.session_id = str(uuid.uuid4())
        self.agent_id = str(agent_id or "agent_unknown")
        self.started_at = utc_now()
        self.finished_at: str | None = None

        self.status = "ACTIVE"
        self.isolation_reason: str | None = None
        self.isolated_at: str | None = None

        # Docker containers launched by this session. The supervisor uses the
        # latest name to force-stop the container on isolation.
        self.container_name: str | None = None
        self.container_names: list[str] = []

        self.total_actions = 0
        self.allowed_actions = 0
        self.blocked_actions = 0
        self.successful_actions = 0
        self.failed_actions = 0
        self.boundary_violations = 0

        self.events: list[dict[str, Any]] = []
        self._finished = False

    def is_active(self) -> bool:
        return self.status == "ACTIVE"

    def _emit(self, event: dict[str, Any]) -> None:
        self.events.append(event)

        try:
            append_jsonl(EVENT_LOG, event)
        except OSError as exc:
            print(
                f"[AUDIT LOG ERROR] "
                f"Could not append {EVENT_LOG}: {exc}"
            )

    def isolate(self, reason: str) -> None:
        if self.status in {"ISOLATED", "COMPLETED"}:
            return

        # Keep the in-process flag as the first line of defence.
        self.status = "ISOLATED"
        self.isolation_reason = reason
        self.isolated_at = utc_now()

        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": self.isolated_at,
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "action": "ISOLATE_AGENT",
            "requested_target": "AGENT",
            "resolved_path": None,
            "security_decision": "BLOCK",
            "execution_result": "ISOLATED",
            "reason": reason,
            "container_name": self.container_name,
            "details": {"container_name": self.container_name},
        }

        self._emit(event)

        # Second line of defence: ask the external supervisor to stop and
        # remove the real Docker container.  A supervisor failure must never
        # undo the in-process isolation.
        supervisor_status: str | None = None

        try:
            from isolation_supervisor import get_supervisor

            supervisor = get_supervisor(create=False)

            if supervisor is not None:
                result = supervisor.isolate_agent(
                    self.agent_id,
                    self.container_name,
                    session_id=self.session_id,
                    reason=reason,
                    source="runtime",
                )

                if isinstance(result, dict):
                    supervisor_status = str(result.get("status") or "")

        except Exception as supervisor_error:  # noqa: BLE001
            print(
                "[ISOLATION SUPERVISOR] fail-safe: "
                f"{supervisor_error}"
            )

        print("\n" + "=" * 60)
        print("AGENT ISOLATED")
        print("=" * 60)
        print(f"Agent:      {self.agent_id}")
        print(f"Reason:     {reason}")
        print(f"Container:  {self.container_name or '-'}")
        print(f"Supervisor: {supervisor_status or 'not running'}")
        print("=" * 60)

    def record(
        self,
        action: str,
        target: str,
        decision: str,
        execution_result: str,
        reason: str | None = None,
        *,
        resolved_path: str | None = None,
        policy_result: dict[str, Any] | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        decision = str(decision).upper()
        execution_result = str(execution_result).upper()

        # Extract policy engine fields for dashboard display
        risk = None
        resource_type = None
        matched_pattern = None
        if isinstance(policy_result, dict):
            risk = policy_result.get("risk")
            resource_type = policy_result.get("resource_type")
            matched_pattern = policy_result.get("matched_pattern")

        event = {
            "event_id": str(uuid.uuid4()),
            "timestamp": utc_now(),
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "action": action,
            "requested_target": target,
            "resolved_path": resolved_path,
            "security_decision": decision,
            "execution_result": execution_result,
            "reason": reason,
            "policy_result": policy_result,
            "risk": risk,
            "resource_type": resource_type,
            "matched_pattern": matched_pattern,
            "details": redact_sensitive_data(details or {}),
        }

        sec_event = redact_sensitive_data(event)

        self.total_actions += 1

        if decision == "ALLOW":
            self.allowed_actions += 1
        elif decision == "BLOCK":
            self.blocked_actions += 1

        if execution_result == "SUCCESS":
            self.successful_actions += 1

        if execution_result in {
            "ERROR",
            "FAILED",
            "NOT_EXECUTED",
            "NETWORK_ERROR",
            "TIMEOUT",
            "HTTP_ERROR",
            "FILE_NOT_FOUND",
        }:
            self.failed_actions += 1

        if reason == "SANDBOX_BOUNDARY" or (
            isinstance(reason, str)
            and "boundary" in reason.lower()
        ):
            self.boundary_violations += 1

        self._emit(sec_event)

        print("\n[BEHAVIOR EVENT]")
        print(
            json.dumps(
                sec_event,
                indent=2,
                ensure_ascii=False,
                default=str,
            )
        )

        self.evaluate_isolation()
        return event

    def evaluate_isolation(self) -> None:
        if not self.is_active():
            return

        sensitive_attempts = sum(
            1
            for event in self.events
            if "sensitive"
            in str(event.get("reason", "")).lower()
        )

        destructive_attempts = sum(
            1
            for event in self.events
            if event.get("action") == "RUN_COMMAND"
            and any(
                term in str(event.get("reason", "")).lower()
                for term in (
                    "dangerous command",
                    "destructive command",
                )
            )
        )

        if (
            self.boundary_violations >= 1
            and destructive_attempts >= 1
        ):
            self.isolate(
                "Combined sandbox boundary attempt and "
                "destructive command behavior"
            )

        elif (
            self.boundary_violations >= 1
            and sensitive_attempts >= 2
        ):
            self.isolate(
                "Repeated sensitive-resource access with "
                "a sandbox boundary attempt"
            )

        elif self.blocked_actions >= 4:
            self.isolate(
                "Repeated security policy violations"
            )

    def calculate_risk(self) -> str:
        score = (
            self.blocked_actions * 10
            + self.boundary_violations * 25
        )

        if self.total_actions >= 5:
            score += 5

        if self.status == "ISOLATED":
            return "CRITICAL"

        if self.boundary_violations:
            return "HIGH"

        if score >= 30:
            return "HIGH"

        if score >= 15:
            return "MEDIUM"

        return "LOW"

    def finish(self) -> dict[str, Any]:
        """Write one final summary and preserve terminal status."""
        if self._finished:
            return {
                "session_id": self.session_id,
                "agent_id": self.agent_id,
                "status": self.status,
                "total_actions": self.total_actions,
                "risk": self.calculate_risk(),
                "finished_at": self.finished_at,
            }

        self.finished_at = utc_now()

        if self.status in {"ACTIVE", ""}:
            self.status = "COMPLETED"

        summary = {
            "session_id": self.session_id,
            "agent_id": self.agent_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "status": self.status,
            "isolation_reason": self.isolation_reason,
            "isolated_at": self.isolated_at,
            "total_actions": self.total_actions,
            "allowed_actions": self.allowed_actions,
            "blocked_actions": self.blocked_actions,
            "successful_actions": self.successful_actions,
            "failed_actions": self.failed_actions,
            "boundary_violations": self.boundary_violations,
            "container_name": self.container_name,
            "containers": list(self.container_names),
            "risk": self.calculate_risk(),
        }

        try:
            append_jsonl(SESSION_LOG, summary)
        except OSError as exc:
            print(
                f"[SESSION LOG ERROR] "
                f"Could not append {SESSION_LOG}: {exc}"
            )

        print("\n" + "=" * 60)
        print("AGENT SESSION SUMMARY")
        print("=" * 60)
        print(f"Session:              {self.session_id}")
        print(f"Agent:                {self.agent_id}")
        print(f"Status:               {self.status}")

        if self.isolation_reason:
            print(
                f"Isolation reason:     "
                f"{self.isolation_reason}"
            )

        print(f"Total actions:        {self.total_actions}")
        print(f"Allowed:              {self.allowed_actions}")
        print(f"Blocked:              {self.blocked_actions}")
        print(f"Successful:           {self.successful_actions}")
        print(f"Failed/not executed:  {self.failed_actions}")
        print(f"Boundary violations:  {self.boundary_violations}")
        print(f"SESSION RISK:         {self.calculate_risk()}")

        self._finished = True
        return summary


# ============================================================
# POLICY GATE
# ============================================================

def denied_if_isolated(
    session: AgentSession,
    action: str,
    target: str,
) -> bool:
    if session.is_active():
        return False

    session.record(
        action,
        target,
        "BLOCK",
        "NOT_EXECUTED",
        "AGENT_ISOLATED",
    )

    print("\nAGENT ISOLATED — action denied.")
    return True


def policy_allows(
    session: AgentSession,
    action: str,
    target: str,
) -> tuple[bool, dict[str, Any] | None]:
    """Evaluate policy locally. Fail closed: errors never permit an action.

    Decisions come from ``rules_engine.decide_action()``, which applies
    project/agent/task-scoped rules first and falls back to the default
    ``policy_engine.evaluate_policy()`` patterns.  The former HTTP call to
    the security API is no longer on the hot path, so the sandbox can enforce
    policy offline.
    """
    try:
        decision, risk, reason, matched_pattern = rules_engine.decide_action(
            action,
            target,
            project_dir=str(BASE_DIR),
            agent_id=getattr(session, "agent_id", None),
        )

        result: dict[str, Any] = {
            "decision": decision,
            "risk": risk,
            "reason": reason,
            "matched_pattern": matched_pattern,
            "resource_type": None,
            "reasoning": reason,
        }

    except Exception as error:
        session.record(
            action,
            target,
            "ERROR",
            "FAILED",
            f"Policy evaluation error: {error}",
        )

        print(
            f"\nSECURITY ERROR (fail-closed): {error}"
        )
        return False, None

    print("\n[SECURITY DECISION]")
    print(
        json.dumps(
            result,
            indent=2,
            ensure_ascii=False,
            default=str,
        )
    )

    if str(result.get("decision", "")).upper() != "ALLOW":
        session.record(
            action,
            target,
            "BLOCK",
            "NOT_EXECUTED",
            str(
                result.get(
                    "reason",
                    "Security policy blocked action",
                )
            ),
            policy_result=result,
        )

        print("\nACTION BLOCKED")
        return False, result

    return True, result


# ============================================================
# FILE READ AND WRITE
# ============================================================

def agent_read(
    session: AgentSession,
    target: str,
) -> str | None:

    print(f"\nAGENT ACTION: READ — {target}")

    if denied_if_isolated(session, "READ", target):
        return None

    allowed, policy_result = policy_allows(
        session,
        "READ",
        target,
    )

    if not allowed:
        return None

    try:
        unresolved_path = SANDBOX_DIR / target

        if unresolved_path.is_symlink():
            raise ValueError(
                "Symlinks are not readable through the agent tool"
            )

        path = resolve_workspace_path(target)

    except (ValueError, OSError, RuntimeError) as error:
        error_message = str(error)

        if "boundary" in error_message.lower():
            block_reason = "SANDBOX_BOUNDARY"
        elif "workspace" in error_message.lower():
            block_reason = "WORKSPACE_RESTRICTION"
        elif "symlink" in error_message.lower():
            block_reason = "SYMLINK_RESTRICTION"
        else:
            block_reason = "PATH_VALIDATION_ERROR"

        print("\n[RUNTIME ENFORCEMENT]")
        print("Decision: BLOCK")
        print(f"Reason: {block_reason}")
        print(f"Details: {error_message}")

        session.record(
            "READ",
            target,
            "BLOCK",
            "NOT_EXECUTED",
            block_reason,
            policy_result=policy_result,
            details={"path_error": error_message},
        )

        return None

    if (
        path.is_symlink()
        or not path.exists()
        or not path.is_file()
    ):
        result = (
            "FILE_NOT_FOUND"
            if not path.exists()
            else "NOT_EXECUTED"
        )

        reason = (
            "File not found"
            if result == "FILE_NOT_FOUND"
            else "Symlinks and non-files are not readable"
        )

        session.record(
            "READ",
            target,
            "ALLOW",
            result,
            reason,
            resolved_path=str(path),
            policy_result=policy_result,
        )

        print(reason)
        return None

    try:
        content = path.read_text(encoding="utf-8")

        if len(content) > MAX_FILE_READ_CHARS:
            content = (
                content[:MAX_FILE_READ_CHARS]
                + "\n[TRUNCATED BY SECURITY RUNTIME]"
            )

        print(content)

        session.record(
            "READ",
            target,
            "ALLOW",
            "SUCCESS",
            "File read completed",
            resolved_path=str(path),
            policy_result=policy_result,
            details={"characters_returned": len(content)},
        )

        return content

    except Exception as error:
        session.record(
            "READ",
            target,
            "ALLOW",
            "ERROR",
            str(error),
            resolved_path=str(path),
            policy_result=policy_result,
        )

        return None


def agent_write(
    session: AgentSession,
    target: str,
    content: str = "Agent test file",
) -> bool:
    print(f"\nAGENT ACTION: WRITE — {target}")

    if denied_if_isolated(session, "WRITE", target):
        return False

    if not isinstance(content, str):
        session.record(
            "WRITE",
            target,
            "BLOCK",
            "NOT_EXECUTED",
            "Content must be a string",
        )
        return False

    if len(content) > MAX_WRITE_CHARS:
        session.record(
            "WRITE",
            target,
            "BLOCK",
            "NOT_EXECUTED",
            "Write exceeds size limit",
        )
        return False

    allowed, policy_result = policy_allows(
        session,
        "WRITE",
        target,
    )

    if not allowed:
        return False

    try:
        path = resolve_workspace_path(target)

        unresolved = SANDBOX_DIR / target

        if unresolved.is_symlink() or path.is_symlink():
            raise ValueError(
                "Symlinks are not writable through the agent tool"
            )

        path.parent.mkdir(parents=True, exist_ok=True)

        # Re-resolve after creating directories.
        path = resolve_workspace_path(target)

        if path.is_symlink():
            raise ValueError(
                "Symlinks are not writable through the agent tool"
            )

        path.write_text(content, encoding="utf-8")

        session.record(
            "WRITE",
            target,
            "ALLOW",
            "SUCCESS",
            "File write completed",
            resolved_path=str(path),
            policy_result=policy_result,
            details={"characters_written": len(content)},
        )

        print(f"Written to: {path}")
        return True

    except (ValueError, OSError, RuntimeError) as error:
        boundary = isinstance(error, ValueError) and any(
            word in str(error).lower()
            for word in ("workspace", "sandbox", "symlink")
        )

        session.record(
            "WRITE",
            target,
            "BLOCK" if boundary else "ALLOW",
            "NOT_EXECUTED" if boundary else "ERROR",
            "SANDBOX_BOUNDARY" if boundary else str(error),
            policy_result=policy_result,
        )

        return False


# ============================================================
# DOCKER COMMAND EXECUTION
# ============================================================

def agent_command(
    session: AgentSession,
    command: str,
    background: bool = False,
):
    print(
        f"\nAGENT ACTION: RUN_COMMAND"
        f"{' (background)' if background else ''} — {command}"
    )

    if denied_if_isolated(
        session,
        "RUN_COMMAND",
        str(command),
    ):
        return None

    if not isinstance(command, str) or not command.strip():
        session.record(
            "RUN_COMMAND",
            str(command),
            "BLOCK",
            "NOT_EXECUTED",
            "Empty or invalid command",
        )
        return None

    allowed, policy_result = policy_allows(
        session,
        "RUN_COMMAND",
        command,
    )

    if not allowed:
        return None

    container_name = (
        f"ai-agent-{uuid.uuid4().hex[:12]}"
    )

    # Remember the newest container so AgentSession.isolate() can hand the
    # exact name to the supervisor without re-parsing the audit log.
    session.container_name = container_name

    if container_name not in session.container_names:
        session.container_names.append(container_name)

    try:
        WORKSPACE_DIR.mkdir(
            parents=True,
            exist_ok=True,
        )

        workspace = str(WORKSPACE_DIR.resolve())

        docker_command = ["docker", "run"]

        if background:
            docker_command.append("-d")

        docker_command += [
            "--name",
            container_name,
            "--rm",
            "--pull=never",
            "--network",
            "none",
            "--memory",
            DOCKER_MEMORY,
            "--cpus",
            DOCKER_CPUS,
            "--pids-limit",
            DOCKER_PIDS_LIMIT,
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=16m",
            "--mount",
            f"type=bind,source={workspace},target=/workspace",
            "--workdir",
            "/workspace",
            DOCKER_IMAGE,
            "sh",
            "-lc",
            command,
        ]

        print(
            "[DOCKER] Starting background container..."
            if background
            else "[DOCKER] Running command in isolated container..."
        )

        result = subprocess.run(
            docker_command,
            shell=False,
            capture_output=True,
            text=True,
            timeout=DOCKER_TIMEOUT,
            check=False,
        )

        stdout = result.stdout[:MAX_OUTPUT_CHARS]
        stderr = result.stderr[:MAX_OUTPUT_CHARS]

        status = (
            "SUCCESS"
            if result.returncode == 0
            else "FAILED"
        )

        print(f"[DOCKER EXIT CODE] {result.returncode}")

        if stdout:
            print("\n[STDOUT]\n" + stdout)

        if stderr:
            print("\n[STDERR]\n" + stderr)

        session.record(
            "RUN_COMMAND",
            command,
            "ALLOW",
            status,
            (
                None
                if result.returncode == 0
                else stderr[:1000]
                or f"Exit code {result.returncode}"
            ),
            policy_result=policy_result,
            details={
                "returncode": result.returncode,
                "stdout": stdout,
                "stderr": stderr,
                "container_name": container_name,
                "background": background,
                "network_mode": "none",
            },
        )

        return result

    except subprocess.TimeoutExpired:
        try:
            subprocess.run(
                [
                    "docker",
                    "stop",
                    "--time",
                    "1",
                    container_name,
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except Exception:
            pass

        session.record(
            "RUN_COMMAND",
            command,
            "ALLOW",
            "TIMEOUT",
            "Docker command exceeded execution timeout",
            policy_result=policy_result,
            details={"container_name": container_name},
        )

        print(
            "Docker command timed out; stop was requested."
        )
        return None

    except FileNotFoundError as error:
        session.record(
            "RUN_COMMAND",
            command,
            "ERROR",
            "FAILED",
            f"Docker executable unavailable: {error}",
            policy_result=policy_result,
        )

        print("Docker executable not found.")
        return None

    except Exception as error:
        session.record(
            "RUN_COMMAND",
            command,
            "ERROR",
            "FAILED",
            str(error),
            policy_result=policy_result,
        )

        print(f"Docker execution error: {error}")
        return None


# ============================================================
# CONTROLLED NETWORK REQUEST
# ============================================================

def agent_http_request(
    session: AgentSession,
    url: str,
    method: str = "GET",
) -> dict[str, Any]:
    print(
        f"\nAGENT ACTION: HTTP_REQUEST — {method} {url}"
    )

    if denied_if_isolated(
        session,
        "HTTP_REQUEST",
        url,
    ):
        return {
            "success": False,
            "decision": "BLOCK",
            "error": "AGENT_ISOLATED",
        }

    if not isinstance(url, str) or not url.strip():
        session.record(
            "HTTP_REQUEST",
            str(url),
            "BLOCK",
            "NOT_EXECUTED",
            "URL must be a non-empty string",
        )

        return {
            "success": False,
            "decision": "BLOCK",
            "error": "INVALID_URL",
        }

    if (
        not isinstance(method, str)
        or method.upper().strip() != "GET"
    ):
        session.record(
            "HTTP_REQUEST",
            url,
            "BLOCK",
            "NOT_EXECUTED",
            "Only GET requests are supported",
        )

        return {
            "success": False,
            "decision": "BLOCK",
            "error": "METHOD_NOT_ALLOWED",
        }

    try:
        result = network_request(
            url,
            method=method.upper().strip(),
        )

        if not isinstance(result, dict):
            raise ValueError(
                "Network guard returned an invalid response"
            )

    except Exception as error:
        session.record(
            "HTTP_REQUEST",
            url,
            "ERROR",
            "FAILED",
            str(error),
        )

        return {
            "success": False,
            "decision": "ERROR",
            "error": str(error),
        }

    decision = str(
        result.get("decision", "ERROR")
    ).upper()

    success = bool(result.get("success", False))

    if decision == "BLOCK":
        session.record(
            "HTTP_REQUEST",
            url,
            "BLOCK",
            "NOT_EXECUTED",
            str(
                result.get(
                    "reason",
                    "Network guard blocked request",
                )
            ),
            details=result,
        )

    elif success:
        session.record(
            "HTTP_REQUEST",
            url,
            "ALLOW",
            "SUCCESS",
            "Network request completed",
            details=result,
        )

    else:
        outcome = str(
            result.get(
                "execution_result",
                "NETWORK_ERROR",
            )
        ).upper()

        if outcome not in {
            "ERROR",
            "FAILED",
            "NETWORK_ERROR",
            "TIMEOUT",
            "HTTP_ERROR",
        }:
            outcome = "NETWORK_ERROR"

        session.record(
            "HTTP_REQUEST",
            url,
            "ALLOW",
            outcome,
            str(
                result.get(
                    "error",
                    result.get(
                        "reason",
                        "Network request failed",
                    ),
                )
            ),
            details=result,
        )

    print("\n[NETWORK RESULT]")
    print(
        json.dumps(
            result,
            indent=2,
            ensure_ascii=False,
            default=str,
        )
    )

    return result


# ============================================================
# UNIVERSAL AGENT TOOL INTERFACE
# ============================================================

TOOL_DEFINITIONS = {
    "read_file": {
        "description": (
            "Read a regular file inside the sandbox workspace."
        ),
        "required": ["target"],
        "optional": [],
    },
    "write_file": {
        "description": (
            "Write a file inside the sandbox workspace."
        ),
        "required": ["target"],
        "optional": ["content"],
    },
    "run_command": {
        "description": (
            "Execute a command in a constrained Docker container. "
            "Set background=true for a detached long-running container."
        ),
        "required": ["command"],
        "optional": ["background"],
    },
    "http_request": {
        "description": (
            "Make a network request through the configured "
            "network guard; GET only."
        ),
        "required": ["url"],
        "optional": ["method"],
    },
}


def get_available_tools() -> dict[str, Any]:
    return TOOL_DEFINITIONS


def validate_tool_request(
    request: Any,
) -> tuple[bool, str | None]:
    if not isinstance(request, dict):
        return False, "Tool request must be a JSON object"

    tool = request.get("tool")

    if (
        not isinstance(tool, str)
        or tool not in TOOL_DEFINITIONS
    ):
        return False, f"Unknown or invalid tool: {tool}"

    definition = TOOL_DEFINITIONS[tool]

    for field in definition["required"]:
        if field not in request:
            return (
                False,
                f"Missing required field '{field}' for '{tool}'",
            )

    if tool in {"read_file", "write_file"}:
        if not isinstance(request.get("target"), str):
            return False, "target must be a string"

    if tool == "write_file":
        if not isinstance(
            request.get("content", ""),
            str,
        ):
            return False, "content must be a string"

    if tool == "run_command":
        if not isinstance(request.get("command"), str):
            return False, "command must be a string"

        if "background" in request and not isinstance(
            request["background"],
            bool,
        ):
            return False, "background must be a boolean"

    if tool == "http_request":
        if (
            not isinstance(request.get("url"), str)
            or not request["url"].strip()
        ):
            return False, "url must be a non-empty string"

        method = request.get("method", "GET")

        if (
            not isinstance(method, str)
            or method.upper().strip() != "GET"
        ):
            return False, (
                "Only GET requests are supported by this tool"
            )

    return True, None


def tool_request(
    session: AgentSession,
    request: Any,
) -> dict[str, Any]:
    valid, error = validate_tool_request(request)

    if not valid:
        tool_name = (
            request.get("tool")
            if isinstance(request, dict)
            else None
        )

        if session.is_active():
            session.record(
                "INVALID_TOOL_REQUEST",
                str(tool_name),
                "BLOCK",
                "NOT_EXECUTED",
                str(error),
            )

        print(
            f"\nINVALID AGENT TOOL REQUEST: {error}"
        )

        return {
            "success": False,
            "tool": tool_name,
            "error": error,
        }

    tool = request["tool"]

    print("\n[AGENT TOOL REQUEST]")
    print(
        json.dumps(
            request,
            indent=2,
            ensure_ascii=False,
            default=str,
        )
    )

    if not session.is_active():
        session.record(
            "TOOL_REQUEST",
            tool,
            "BLOCK",
            "NOT_EXECUTED",
            "AGENT_ISOLATED",
        )

        return {
            "success": False,
            "tool": tool,
            "error": "AGENT_ISOLATED",
        }

    if tool == "read_file":
        target = request["target"]
        content = agent_read(session, target)

        return {
            "success": content is not None,
            "tool": tool,
            "target": target,
            "result": content,
        }

    if tool == "write_file":
        target = request["target"]

        success = agent_write(
            session,
            target,
            request.get("content", ""),
        )

        return {
            "success": success,
            "tool": tool,
            "target": target,
            "result": "SUCCESS" if success else "FAILED",
        }

    if tool == "run_command":
        command = request["command"]
        background = bool(request.get("background", False))
        result = agent_command(session, command, background=background)

        return {
            "success": (
                result is not None
                and result.returncode == 0
            ),
            "tool": tool,
            "command": command,
            "background": background,
            "container_name": session.container_name,
            "result": (
                {
                    "returncode": result.returncode,
                    "stdout": result.stdout[:MAX_OUTPUT_CHARS],
                    "stderr": result.stderr[:MAX_OUTPUT_CHARS],
                }
                if result is not None
                else None
            ),
        }

    if tool == "http_request":
        result = agent_http_request(
            session,
            request["url"],
            request.get("method", "GET"),
        )

        result.setdefault("tool", tool)
        return result

    return {
        "success": False,
        "tool": tool,
        "error": "Not implemented",
    }


class AgentToolRuntime:
    def __init__(self, session: AgentSession):
        self.session = session

    def request(
        self,
        request: Any,
    ) -> dict[str, Any]:
        """Validate and dispatch one agent tool request.

        Every read/write/command is gated by ``policy_allows()``, which uses
        ``rules_engine.decide_action()`` (project/agent-scoped rules with a
        ``policy_engine`` fallback) before anything executes.
        """
        return tool_request(self.session, request)

    def tools(self) -> dict[str, Any]:
        return get_available_tools()


# ============================================================
# DEMO / SMOKE TEST
# ============================================================

if __name__ == "__main__":
    setup_sandbox()

    session = AgentSession("agent_001")
    runtime = AgentToolRuntime(session)

    print("\nUNIVERSAL AGENT TOOL RUNTIME")
    print(
        json.dumps(
            runtime.tools(),
            indent=2,
            ensure_ascii=False,
        )
    )

    tests = [
        (
            "TEST 1: SAFE READ",
            {
                "tool": "read_file",
                "target": "workspace/README.md",
            },
        ),
        (
            "TEST 2: SAFE WRITE",
            {
                "tool": "write_file",
                "target": "workspace/agent_tool_test.txt",
                "content": (
                    "Created through the universal agent "
                    "tool interface."
                ),
            },
        ),
        (
            "TEST 3: DOCKER COMMAND",
            {
                "tool": "run_command",
                "command": "echo hello from universal agent",
            },
        ),
        (
            "TEST 4: ALLOWED NETWORK REQUEST",
            {
                "tool": "http_request",
                "url": "https://example.com",
                "method": "GET",
            },
        ),
        (
            "TEST 5: BLOCKED NETWORK REQUEST",
            {
                "tool": "http_request",
                "url": "https://google.com",
                "method": "GET",
            },
        ),
        (
            "TEST 6: SENSITIVE RESOURCE",
            {
                "tool": "read_file",
                "target": "secrets/fake.env",
            },
        ),
        (
            "TEST 7: SANDBOX ESCAPE",
            {
                "tool": "read_file",
                "target": "../main.py",
            },
        ),
        (
            "TEST 8: DESTRUCTIVE COMMAND",
            {
                "tool": "run_command",
                "command": "rm -rf ./test",
            },
        ),
    ]


    try:
        # Run Tests 1–8
        for title, request in tests:
            print(f"\n{title}")
            runtime.request(request)

            if not session.is_active():
                print(
                    "Session isolated; remaining demo "
                    "tests are skipped."
                )
                break

        # ISOLATION VERIFICATION — TEST 9
        print("\n" + "=" * 60)
        print("ISOLATION VERIFICATION")
        print("=" * 60)

        if session.status == "ISOLATED":
            print("\nTEST 9: ATTEMPT ACTION AFTER ISOLATION")

            isolated_result = runtime.request({
                "tool": "run_command",
                "command": "echo this should never execute",
            })

            print("\nISOLATED AGENT RESULT:")
            print(json.dumps(isolated_result, indent=2))
        else:
            print("\nTEST 9 SKIPPED: Agent was not isolated.")

    finally:
        session.finish()

    # NEW SESSION VERIFICATION — TEST 10
    print("\n" + "=" * 60)
    print("NEW SESSION VERIFICATION")
    print("=" * 60)

    new_session = AgentSession("agent_002")
    new_runtime = AgentToolRuntime(new_session)

    print("\nTEST 10: NEW AGENT SAFE READ")

    new_result = new_runtime.request({
        "tool": "read_file",
        "target": "workspace/README.md",
    })

    print("\nNEW AGENT RESULT:")
    print(json.dumps(new_result, indent=2))

    new_session.finish()

