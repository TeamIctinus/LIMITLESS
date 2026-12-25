"""Tests for sensitive-data redaction across every event producer."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
HOOK_PATH = PROJECT_ROOT / "hooks" / "claude_code_hook.py"

sys.path.insert(0, str(PROJECT_ROOT))

import event_redaction  # noqa: E402
import event_schema  # noqa: E402

SECRET = "sk-live-abcdefgh12345678"
GITHUB_TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
PASSWORD = "hunter2-not-for-logs"


class TestRedactionHelper:
    def test_redacts_sensitive_keys_recursively(self):
        payload = {
            "token": SECRET,
            "nested": {
                "api_key": "abc123",
                "safe": "visible",
                "items": [{"password": PASSWORD}],
            },
        }

        redacted = event_redaction.redact_sensitive_data(payload)

        assert redacted["token"] == event_redaction.REDACTED
        assert redacted["nested"]["api_key"] == event_redaction.REDACTED
        assert redacted["nested"]["safe"] == "visible"
        assert redacted["nested"]["items"][0]["password"] == event_redaction.REDACTED
        # The caller's object is never mutated.
        assert payload["token"] == SECRET

    def test_redacts_credential_shapes_inside_strings(self):
        text = (
            f"Authorization: Bearer {SECRET} "
            f"token={GITHUB_TOKEN} password={PASSWORD}"
        )

        redacted = event_redaction.redact_sensitive_data(text)

        assert SECRET not in redacted
        assert GITHUB_TOKEN not in redacted
        assert PASSWORD not in redacted
        assert event_redaction.REDACTED in redacted

    def test_sandbox_runtime_reuses_the_same_helper(self):
        import sandbox_runtime

        assert (
            sandbox_runtime.redact_sensitive_data
            is event_redaction.redact_sensitive_data
        )


class TestAppendSafetyNet:
    def test_append_event_redacts_direct_callers(self, tmp_path):
        event = event_schema.new_event(
            "direct",
            details={"token": SECRET, "command": f"echo {GITHUB_TOKEN}"},
            target=f"https://example.com/?token={SECRET}",
            reason=f"password={PASSWORD}",
        )
        path = event_schema.append_event(event, path=tmp_path / "direct.jsonl")

        text = path.read_text(encoding="utf-8")
        assert SECRET not in text
        assert GITHUB_TOKEN not in text
        assert PASSWORD not in text
        stored = event_schema.parse_event(text.strip())
        assert stored.details["token"] == event_redaction.REDACTED
        assert event_redaction.REDACTED in stored.target
        assert event_redaction.REDACTED in stored.reason


class TestProducerRedaction:
    def run_hook(self, payload, home, cwd):
        env = os.environ.copy()
        env["LIMITLESS_HOME"] = str(home)

        return subprocess.run(
            [str(Path(sys.executable).resolve()), str(HOOK_PATH)],
            input=json.dumps(payload).encode("utf-8"),
            cwd=str(cwd),
            env=env,
            capture_output=True,
            timeout=60,
        )

    def test_claude_hook_redacts_details_before_append(self, tmp_path):
        home = tmp_path / "home"
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()
        payload = {
            "hook_event_name": "PostToolUse",
            "session_id": "session-secret",
            "tool_name": "Bash",
            "tool_input": {
                "command": f"export API_KEY={SECRET}",
                "password": PASSWORD,
            },
            "tool_response": {"token": GITHUB_TOKEN},
            "cwd": str(cwd),
        }

        result = self.run_hook(payload, home, cwd)

        assert result.returncode == 0, result.stderr
        path = home / "events" / "claude-code.jsonl"
        text = path.read_text(encoding="utf-8")
        assert SECRET not in text
        assert GITHUB_TOKEN not in text
        assert PASSWORD not in text
        assert event_redaction.REDACTED in text

        event = event_schema.parse_event(text.strip())
        assert event.action == "RUN_COMMAND"
        assert SECRET not in str(event.details)

    def test_cli_events_emit_redacts_details(self, tmp_path):
        home = tmp_path / "home"
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()
        env = os.environ.copy()
        env["LIMITLESS_HOME"] = str(home)
        env["NO_COLOR"] = "1"
        env["PYTHONPATH"] = os.pathsep.join(
            [str(PROJECT_ROOT), env.get("PYTHONPATH", "")]
        )

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "limitless.cli",
                "events",
                "emit",
                "--agent",
                "cli-agent",
                "--details",
                json.dumps(
                    {
                        "token": SECRET,
                        "command": f"curl -H 'Authorization: Bearer {GITHUB_TOKEN}'",
                    }
                ),
                "--json",
            ],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )

        assert result.returncode == 0, result.stderr
        text = (home / "events" / "cli-agent.jsonl").read_text(encoding="utf-8")
        assert SECRET not in text
        assert GITHUB_TOKEN not in text
        assert event_redaction.REDACTED in text
        event = event_schema.parse_event(text.strip())
        assert event.details["token"] == event_redaction.REDACTED
