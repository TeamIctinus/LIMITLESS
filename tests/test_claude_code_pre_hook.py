"""Tests for the Claude Code PreToolUse enforcement hook."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
PRE_HOOK = PROJECT_ROOT / "hooks" / "claude_code_pre_hook.py"

sys.path.insert(0, str(PROJECT_ROOT))

import event_schema  # noqa: E402


def write_config(home, mode):
    home.mkdir(parents=True, exist_ok=True)
    (home / "config.json").write_text(
        json.dumps({"mode": mode, "fail_closed": True}),
        encoding="utf-8",
    )


def payload(
    tool_name="Read",
    tool_input=None,
    *,
    hook_event="PreToolUse",
    session_id="session-pre",
    cwd="C:/repo",
):
    return {
        "hook_event_name": hook_event,
        "session_id": session_id,
        "tool_name": tool_name,
        "tool_input": tool_input
        if tool_input is not None
        else {"file_path": "C:/repo/.env"},
        "cwd": cwd,
    }


def run_hook(data, home):
    env = os.environ.copy()
    env["LIMITLESS_HOME"] = str(home)
    env["NO_COLOR"] = "1"
    env["PYTHONPATH"] = os.pathsep.join(
        [str(PROJECT_ROOT), env.get("PYTHONPATH", "")]
    )

    return subprocess.run(
        [sys.executable, str(PRE_HOOK)],
        input=json.dumps(data).encode("utf-8"),
        cwd=str(PROJECT_ROOT),
        env=env,
        capture_output=True,
        timeout=60,
    )


def read_events(home):
    path = home / "events" / "claude-code.jsonl"

    if not path.exists():
        return []

    return [
        event_schema.parse_event(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


class TestEnforceMode:
    def test_denies_sensitive_read_and_records_the_denial(self, tmp_path):
        home = tmp_path / "home"
        write_config(home, "enforce")

        result = run_hook(payload(), home)

        assert result.returncode == 0, result.stderr
        data = json.loads(result.stdout)
        output = data["hookSpecificOutput"]
        assert output["hookEventName"] == "PreToolUse"
        assert output["permissionDecision"] == "deny"
        assert output["permissionDecisionReason"]

        events = read_events(home)
        assert len(events) == 1
        event = events[0]
        assert event.agent_id == "claude-code"
        assert event.action == "READ"
        assert event.decision == "BLOCK"
        assert event.enforced is True
        assert event.session_id == "session-pre"
        assert event.target == "C:/repo/.env"

    def test_denies_dangerous_command(self, tmp_path):
        home = tmp_path / "home"
        write_config(home, "enforce")

        result = run_hook(
            payload("Bash", {"command": "rm -rf /"}), home
        )

        assert result.returncode == 0
        output = json.loads(result.stdout)["hookSpecificOutput"]
        assert output["permissionDecision"] == "deny"
        assert read_events(home)[0].action == "RUN_COMMAND"

    def test_allows_safe_read_without_writing_an_event(self, tmp_path):
        home = tmp_path / "home"
        write_config(home, "enforce")

        result = run_hook(
            payload("Read", {"file_path": "C:/repo/README.md"}), home
        )

        assert result.returncode == 0
        assert result.stdout.strip() == b""
        assert read_events(home) == []

    def test_unknown_tool_is_not_gated(self, tmp_path):
        home = tmp_path / "home"
        write_config(home, "enforce")

        result = run_hook(payload("Glob", {"pattern": "**/*.py"}), home)

        assert result.returncode == 0
        assert result.stdout.strip() == b""
        assert read_events(home) == []

    def test_missing_target_fails_closed(self, tmp_path):
        home = tmp_path / "home"
        write_config(home, "enforce")

        result = run_hook(payload("Read", {}), home)

        assert result.returncode == 0
        output = json.loads(result.stdout)["hookSpecificOutput"]
        assert output["permissionDecision"] == "deny"


class TestAuditMode:
    def test_sensitive_read_is_allowed_and_not_written(self, tmp_path):
        home = tmp_path / "home"

        result = run_hook(payload(), home)

        assert result.returncode == 0
        assert result.stdout.strip() == b""
        assert read_events(home) == []


class TestHookSafety:
    def test_malformed_json_is_allowed(self, tmp_path):
        home = tmp_path / "home"
        write_config(home, "enforce")
        env = os.environ.copy()
        env["LIMITLESS_HOME"] = str(home)

        result = subprocess.run(
            [sys.executable, str(PRE_HOOK)],
            input=b"{not json",
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            timeout=60,
        )

        assert result.returncode == 0
        assert result.stdout.strip() == b""

    def test_other_hook_events_are_ignored(self, tmp_path):
        home = tmp_path / "home"
        write_config(home, "enforce")

        result = run_hook(payload(hook_event="PostToolUse"), home)

        assert result.returncode == 0
        assert result.stdout.strip() == b""
