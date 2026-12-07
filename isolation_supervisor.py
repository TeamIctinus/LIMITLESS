"""External isolation supervisor for the LIMITLESS sandbox.

The in-process ``AgentSession.isolate()`` flag is only a soft stop: code that
bypasses ``AgentToolRuntime`` can ignore it.  This module adds a real,
out-of-band enforcer that watches the audit logs and force-stops / removes the
Docker container belonging to an isolated agent.

It runs as a daemon thread in the same process as the sandbox by default.  The
watcher is deliberately small and fail-safe: log parsing errors, missing
Docker, or failed kill commands are recorded and never crash the caller.

Public entry points
-------------------
``IsolationSupervisor``
    Watcher + kill logic.
``get_supervisor()`` / ``start_supervisor()``
    Process-wide singleton helpers used by ``sandbox_runtime``.
``load_supervisor_status()``
    Read persisted state for the ``limitless supervisor status`` command.
``cleanup_agent_containers()``
    Safety net used by the demo to remove leaked ``ai-agent-*`` containers.
"""

from __future__ import annotations

import json
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

BASE_DIR = Path(__file__).resolve().parent

SESSION_LOG = BASE_DIR / "sandbox_sessions.jsonl"
EVENT_LOG = BASE_DIR / "sandbox_events.jsonl"
SUPERVISOR_LOG = BASE_DIR / "supervisor_events.jsonl"

DEFAULT_POLL_INTERVAL = 0.5
DEFAULT_STOP_TIMEOUT = 5
DEFAULT_RM_TIMEOUT = 5
STATUS_EVENT_LIMIT = 100
EVENT_SCAN_LIMIT = 5000

CONTAINER_PREFIX = "ai-agent-"

# Statuses written to supervisor_events.jsonl.
KILLED = "KILLED"
REMOVED = "REMOVED"
ALREADY_GONE = "ALREADY_GONE"
NO_CONTAINER = "NO_CONTAINER"
KILL_FAILED = "KILL_FAILED"
DOCKER_UNAVAILABLE = "DOCKER_UNAVAILABLE"
ERROR = "ERROR"
DUPLICATE = "DUPLICATE"
SESSION_ONLY = "SESSION_ONLY"

DockerRunner = Callable[[list[str]], dict[str, Any]]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# JSONL helpers
# ---------------------------------------------------------------------------

def _append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("a", encoding="utf-8") as handle:
        handle.write(
            json.dumps(record, ensure_ascii=False, default=str) + "\n"
        )


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []

    if not path.exists():
        return records

    try:
        with path.open("r", encoding="utf-8") as handle:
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
        return records

    return records


def _tail_records(path: Path, limit: int = EVENT_SCAN_LIMIT) -> list[dict[str, Any]]:
    """Return up to *limit* parsed records from the end of a JSONL file."""

    if limit <= 0:
        return []

    try:
        with path.open("rb") as handle:
            handle.seek(0, 2)
            position = handle.tell()
            block = 8192
            data = b""

            while position > 0 and data.count(b"\n") <= limit:
                read_size = min(block, position)
                position -= read_size
                handle.seek(position)
                data = handle.read(read_size) + data
                block = min(block * 2, 512 * 1024)
    except OSError:
        return []

    if not data:
        return []

    lines = data.split(b"\n")

    if not data.endswith(b"\n"):
        lines = lines[:-1]

    records: list[dict[str, Any]] = []

    for raw_line in [line for line in lines if line.strip()][-limit:]:
        try:
            record = json.loads(raw_line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue

        if isinstance(record, dict):
            records.append(record)

    return records


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


# ---------------------------------------------------------------------------
# Docker helpers (fail-safe)
# ---------------------------------------------------------------------------

def _run_docker(
    args: list[str],
    *,
    docker_bin: str = "docker",
    timeout: float = DEFAULT_STOP_TIMEOUT,
    docker_runner: DockerRunner | None = None,
) -> dict[str, Any]:
    """Run one docker command and always return a result dict."""

    command = [docker_bin, *args]

    if docker_runner is not None:
        try:
            result = docker_runner(args)
            result.setdefault("command", command)
            return result
        except Exception as exc:  # noqa: BLE001 - supervisor must not crash
            return {
                "command": command,
                "returncode": None,
                "stdout": "",
                "stderr": "",
                "error": str(exc),
            }

    try:
        completed = subprocess.run(
            command,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return {
            "command": command,
            "returncode": completed.returncode,
            "stdout": (completed.stdout or "")[:4000],
            "stderr": (completed.stderr or "")[:4000],
            "error": None,
        }
    except FileNotFoundError as exc:
        return {
            "command": command,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": f"Docker executable unavailable: {exc}",
        }
    except subprocess.TimeoutExpired:
        return {
            "command": command,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": f"Docker command timed out after {timeout}s",
        }
    except Exception as exc:  # noqa: BLE001 - supervisor must not crash
        return {
            "command": command,
            "returncode": None,
            "stdout": "",
            "stderr": "",
            "error": str(exc),
        }


def _combined_output(*results: dict[str, Any]) -> str:
    parts: list[str] = []

    for result in results:
        parts.append(str(result.get("stdout") or ""))
        parts.append(str(result.get("stderr") or ""))
        parts.append(str(result.get("error") or ""))

    return " ".join(parts).lower()


def _classify(stop: dict[str, Any], rm: dict[str, Any]) -> str:
    output = _combined_output(stop, rm)

    if "docker executable unavailable" in output:
        return DOCKER_UNAVAILABLE

    if stop.get("returncode") == 0 and rm.get("returncode") == 0:
        return KILLED

    if rm.get("returncode") == 0:
        return REMOVED

    if "no such container" in output or "no such object" in output:
        return ALREADY_GONE

    if stop.get("error") or rm.get("error"):
        return ERROR

    return KILL_FAILED


def stop_and_remove_container(
    container_name: str,
    *,
    docker_bin: str = "docker",
    stop_timeout: float = DEFAULT_STOP_TIMEOUT,
    rm_timeout: float = DEFAULT_RM_TIMEOUT,
    docker_runner: DockerRunner | None = None,
) -> dict[str, Any]:
    """``docker stop --time 1`` then ``docker rm -f``. Never raises."""

    stop = _run_docker(
        ["stop", "--time", "1", container_name],
        docker_bin=docker_bin,
        timeout=stop_timeout,
        docker_runner=docker_runner,
    )
    rm = _run_docker(
        ["rm", "-f", container_name],
        docker_bin=docker_bin,
        timeout=rm_timeout,
        docker_runner=docker_runner,
    )

    return {
        "timestamp": utc_now(),
        "container": container_name,
        "status": _classify(stop, rm),
        "stop": stop,
        "rm": rm,
    }


def _list_live_containers(
    *,
    docker_bin: str = "docker",
    timeout: float = DEFAULT_STOP_TIMEOUT,
) -> tuple[list[str], str | None]:
    """Return running ``ai-agent-*`` container names and an optional error."""

    try:
        completed = subprocess.run(
            [
                docker_bin,
                "ps",
                "--filter",
                f"name={CONTAINER_PREFIX}",
                "--format",
                "{{.Names}}",
            ],
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        return [], f"Docker executable unavailable: {exc}"
    except subprocess.TimeoutExpired:
        return [], f"docker ps timed out after {timeout}s"
    except Exception as exc:  # noqa: BLE001
        return [], str(exc)

    if completed.returncode != 0:
        return [], (completed.stderr or completed.stdout or "docker ps failed").strip()

    names = [
        line.strip()
        for line in (completed.stdout or "").splitlines()
        if line.strip()
    ]
    return names, None


# ---------------------------------------------------------------------------
# Supervisor
# ---------------------------------------------------------------------------

class IsolationSupervisor:
    """Watch audit logs and force-stop containers for isolated agents."""

    def __init__(
        self,
        *,
        session_log: Path = SESSION_LOG,
        event_log: Path = EVENT_LOG,
        supervisor_log: Path = SUPERVISOR_LOG,
        docker_bin: str = "docker",
        poll_interval: float = DEFAULT_POLL_INTERVAL,
        stop_timeout: float = DEFAULT_STOP_TIMEOUT,
        rm_timeout: float = DEFAULT_RM_TIMEOUT,
        docker_runner: DockerRunner | None = None,
    ) -> None:
        self.session_log = Path(session_log)
        self.event_log = Path(event_log)
        self.supervisor_log = Path(supervisor_log)
        self.docker_bin = docker_bin
        self.poll_interval = poll_interval
        self.stop_timeout = stop_timeout
        self.rm_timeout = rm_timeout
        self._docker_runner = docker_runner

        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._state_lock = threading.Lock()
        self._agents: dict[str, dict[str, Any]] = {}
        self._handled: set[tuple[str, ...]] = set()
        self._cursors: dict[str, dict[str, Any]] = {}

    # -- lifecycle ---------------------------------------------------------

    @property
    def running(self) -> bool:
        thread = self._thread
        return thread is not None and thread.is_alive()

    def start(self) -> "IsolationSupervisor":
        """Start the watcher thread (idempotent)."""

        with self._state_lock:
            if self.running:
                return self

            self._stop_event.clear()
            self._prime_cursors()
            self._thread = threading.Thread(
                target=self._run,
                name="isolation-supervisor",
                daemon=True,
            )
            self._thread.start()

        return self

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        thread = self._thread

        if thread is not None:
            thread.join(timeout)

        with self._state_lock:
            self._thread = None

    def _prime_cursors(self) -> None:
        # Only react to records appended after startup; never kill based on
        # historical sessions from an earlier run.
        self._cursors = {
            str(path): {"offset": _file_size(path), "partial": b""}
            for path in (self.session_log, self.event_log)
        }

    def _run(self) -> None:
        while not self._stop_event.wait(self.poll_interval):
            try:
                self.poll_once()
            except Exception as exc:  # noqa: BLE001
                print(f"[ISOLATION SUPERVISOR] poll error: {exc}")

    # -- polling -----------------------------------------------------------

    def poll_once(self) -> None:
        for record in self._read_new(self.session_log):
            if str(record.get("status", "")).upper() != "ISOLATED":
                continue

            self._handle_record(record, source="session-log")

        for record in self._read_new(self.event_log):
            if str(record.get("action", "")).upper() != "ISOLATE_AGENT":
                continue

            self._handle_record(record, source="event-log")

    def _read_new(self, path: Path) -> list[dict[str, Any]]:
        key = str(path)
        state = self._cursors.setdefault(
            key,
            {"offset": _file_size(path), "partial": b""},
        )

        try:
            size = path.stat().st_size
        except OSError:
            return []

        if size < state["offset"]:
            state["offset"] = 0
            state["partial"] = b""

        if size == state["offset"]:
            return []

        try:
            with path.open("rb") as handle:
                handle.seek(state["offset"])
                chunk = handle.read(size - state["offset"])
        except OSError as exc:
            print(f"[ISOLATION SUPERVISOR] cannot read {path.name}: {exc}")
            return []

        state["offset"] += len(chunk)

        data = state["partial"] + chunk
        lines = data.split(b"\n")
        state["partial"] = lines.pop()

        records: list[dict[str, Any]] = []

        for raw_line in lines:
            raw_line = raw_line.strip()

            if not raw_line:
                continue

            try:
                record = json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue

            if isinstance(record, dict):
                records.append(record)

        return records

    def _handle_record(
        self,
        record: dict[str, Any],
        *,
        source: str,
    ) -> dict[str, Any] | None:
        agent_id = str(record.get("agent_id") or "agent_unknown")
        session_id = record.get("session_id")
        reason = record.get("isolation_reason") or record.get("reason")

        details = record.get("details")

        if not isinstance(details, dict):
            details = {}

        container = (
            details.get("container_name")
            or record.get("container_name")
        )

        return self.isolate_agent(
            agent_id,
            container,
            session_id=session_id,
            reason=reason,
            source=source,
        )

    # -- kill path ---------------------------------------------------------

    def find_container(
        self,
        agent_id: str,
        session_id: str | None = None,
    ) -> str | None:
        """Find the newest RUN_COMMAND container for an agent/session.

        Blocked commands have no ``container_name`` and are skipped, so the
        returned name is the most recent container that actually launched.
        """

        records = _tail_records(self.event_log)

        for record in reversed(records):
            if str(record.get("action", "")).upper() != "RUN_COMMAND":
                continue

            if str(record.get("agent_id")) != str(agent_id):
                continue

            if session_id and record.get("session_id") != session_id:
                continue

            details = record.get("details")

            if not isinstance(details, dict):
                details = {}

            container = (
                details.get("container_name")
                or record.get("container_name")
            )

            if container:
                return str(container)

        # Some callers only know the agent; retry without the session filter.
        if session_id:
            return self.find_container(agent_id, None)

        return None

    def isolate_agent(
        self,
        agent_id: str,
        container_name: str | None = None,
        *,
        session_id: str | None = None,
        reason: str | None = None,
        source: str = "direct",
    ) -> dict[str, Any]:
        """Stop and remove the agent's container; persist the outcome."""

        agent_id = str(agent_id or "agent_unknown")
        session_id = str(session_id) if session_id else None

        if not container_name:
            container_name = self.find_container(agent_id, session_id)

        container_name = str(container_name) if container_name else None

        if session_id:
            key: tuple[str, ...] = ("session", session_id)
        else:
            key = ("agent", agent_id, container_name or "")

        with self._state_lock:
            if key in self._handled:
                existing = self._agents.get(agent_id)

                if existing is not None:
                    return dict(existing)

                return {
                    "timestamp": utc_now(),
                    "agent_id": agent_id,
                    "session_id": session_id,
                    "container": container_name,
                    "status": DUPLICATE,
                    "reason": reason,
                    "source": source,
                }

            self._handled.add(key)

        if container_name is None:
            record = {
                "timestamp": utc_now(),
                "agent_id": agent_id,
                "session_id": session_id,
                "container": None,
                "status": NO_CONTAINER,
                "reason": reason,
                "source": source,
                "stop": None,
                "rm": None,
            }
        else:
            result = stop_and_remove_container(
                container_name,
                docker_bin=self.docker_bin,
                stop_timeout=self.stop_timeout,
                rm_timeout=self.rm_timeout,
                docker_runner=self._docker_runner,
            )
            record = {
                "timestamp": result["timestamp"],
                "agent_id": agent_id,
                "session_id": session_id,
                "container": container_name,
                "status": result["status"],
                "reason": reason,
                "source": source,
                "stop": result["stop"],
                "rm": result["rm"],
            }

        self._store(record)

        print(
            f"[ISOLATION SUPERVISOR] agent={agent_id} "
            f"container={container_name or '-'} status={record['status']}"
        )

        return record

    def _store(self, record: dict[str, Any]) -> None:
        with self._state_lock:
            self._agents[str(record.get("agent_id"))] = dict(record)

        try:
            _append_jsonl(self.supervisor_log, record)
        except OSError as exc:
            print(f"[ISOLATION SUPERVISOR] log error: {exc}")

    def status(self) -> list[dict[str, Any]]:
        with self._state_lock:
            records = [dict(value) for value in self._agents.values()]

        records.sort(key=lambda item: str(item.get("timestamp") or ""), reverse=True)
        return records


# ---------------------------------------------------------------------------
# Process-wide singleton helpers
# ---------------------------------------------------------------------------

_supervisor_lock = threading.Lock()
_supervisor: IsolationSupervisor | None = None


def get_supervisor(
    *,
    create: bool = True,
    **kwargs: Any,
) -> IsolationSupervisor | None:
    """Return the process-wide supervisor, optionally creating it."""

    global _supervisor

    with _supervisor_lock:
        if _supervisor is None and create:
            _supervisor = IsolationSupervisor(**kwargs)

        return _supervisor


def start_supervisor(**kwargs: Any) -> IsolationSupervisor:
    supervisor = get_supervisor(create=True, **kwargs)

    if supervisor is None:  # pragma: no cover - defensive
        raise RuntimeError("could not create isolation supervisor")

    return supervisor.start()


def stop_supervisor() -> None:
    supervisor = get_supervisor(create=False)

    if supervisor is not None:
        supervisor.stop()


# ---------------------------------------------------------------------------
# Status for the CLI (works across processes)
# ---------------------------------------------------------------------------

def load_supervisor_status(
    *,
    include_docker: bool = True,
    docker_bin: str = "docker",
) -> dict[str, Any]:
    """Read persisted supervisor state and (optionally) live containers."""

    events = _read_jsonl(SUPERVISOR_LOG)
    sessions = [
        record
        for record in _read_jsonl(SESSION_LOG)
        if str(record.get("status", "")).upper() == "ISOLATED"
    ]

    agents: dict[str, dict[str, Any]] = {}

    for event in events:
        agent_id = str(event.get("agent_id") or "agent_unknown")
        agents[agent_id] = {
            "agent_id": agent_id,
            "session_id": event.get("session_id"),
            "container": event.get("container"),
            "status": event.get("status"),
            "reason": event.get("reason"),
            "timestamp": event.get("timestamp"),
            "source": event.get("source"),
        }

    for session in sessions:
        agent_id = str(session.get("agent_id") or "agent_unknown")

        if agent_id in agents:
            continue

        agents[agent_id] = {
            "agent_id": agent_id,
            "session_id": session.get("session_id"),
            "container": session.get("container_name"),
            "status": SESSION_ONLY,
            "reason": session.get("isolation_reason"),
            "timestamp": session.get("isolated_at") or session.get("finished_at"),
            "source": "session-log",
        }

    agent_list = sorted(
        agents.values(),
        key=lambda item: str(item.get("timestamp") or ""),
        reverse=True,
    )

    live_containers: list[str] = []
    docker_error: str | None = None

    if include_docker:
        live_containers, docker_error = _list_live_containers(
            docker_bin=docker_bin,
        )

    return {
        "agents": agent_list,
        "events": events[-STATUS_EVENT_LIMIT:],
        "isolated_sessions": sessions[-STATUS_EVENT_LIMIT:],
        "live_containers": live_containers,
        "docker_error": docker_error,
        "supervisor_log": str(SUPERVISOR_LOG),
    }


def cleanup_agent_containers(
    container_names: list[str] | None = None,
    *,
    docker_bin: str = "docker",
) -> list[dict[str, Any]]:
    """Safety net: stop any running ``ai-agent-*`` containers still alive.

    If *container_names* is provided, only those names are touched.
    """

    live, error = _list_live_containers(docker_bin=docker_bin)

    if error:
        return []

    wanted = set(container_names) if container_names else None
    results: list[dict[str, Any]] = []

    for name in live:
        if wanted is not None and name not in wanted:
            continue

        result = stop_and_remove_container(name, docker_bin=docker_bin)
        record = {
            "timestamp": result["timestamp"],
            "agent_id": "demo-cleanup",
            "session_id": None,
            "container": name,
            "status": result["status"],
            "reason": "safety cleanup after demo",
            "source": "cleanup",
            "stop": result["stop"],
            "rm": result["rm"],
        }

        try:
            _append_jsonl(SUPERVISOR_LOG, record)
        except OSError:
            pass

        results.append(record)

    return results
