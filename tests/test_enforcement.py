"""Tests for the opt-in enforcement gate and its CLI."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import enforcement  # noqa: E402
import rules_engine  # noqa: E402


def write_config(home, **values):
    home.mkdir(parents=True, exist_ok=True)
    payload = {"mode": "audit", "fail_closed": True}
    payload.update(values)
    (home / "config.json").write_text(json.dumps(payload), encoding="utf-8")


@pytest.fixture(autouse=True)
def clear_rules_cache():
    rules_engine._rules_cache = None
    rules_engine._rules_file_path = None
    yield
    rules_engine._rules_cache = None
    rules_engine._rules_file_path = None


def write_rules(path, rules):
    path.write_text(
        json.dumps({"version": "1.0", "rules": rules}), encoding="utf-8"
    )


class TestAuditMode:
    def test_default_mode_is_audit_and_never_denies(self, tmp_path):
        decision = enforcement.gate("READ", ".env", home=tmp_path)

        assert decision.mode == "audit"
        assert decision.decision == "BLOCK"
        assert decision.allowed is True
        assert decision.risk == "HIGH"
        assert decision.reason

    def test_safe_read_is_allowed(self, tmp_path):
        decision = enforcement.gate("READ", "README.md", home=tmp_path)

        assert decision.decision == "ALLOW"
        assert decision.allowed is True

    def test_corrupt_config_falls_back_to_audit(self, tmp_path):
        (tmp_path / "config.json").write_text("{not json", encoding="utf-8")

        assert enforcement.load_config(tmp_path)["mode"] == "audit"
        assert enforcement.gate("READ", ".env", home=tmp_path).allowed is True


class TestEnforceMode:
    def test_blocks_sensitive_read(self, tmp_path):
        write_config(tmp_path, mode="enforce")

        decision = enforcement.gate("READ", ".env", home=tmp_path)

        assert decision.mode == "enforce"
        assert decision.decision == "BLOCK"
        assert decision.allowed is False

    def test_allows_safe_read(self, tmp_path):
        write_config(tmp_path, mode="enforce")

        assert enforcement.gate(
            "READ", "README.md", home=tmp_path
        ).allowed is True

    def test_environment_override_wins_over_config(self, tmp_path, monkeypatch):
        write_config(tmp_path, mode="audit")
        monkeypatch.setenv("LIMITLESS_MODE", "enforce")

        assert enforcement.gate(
            "READ", ".env", home=tmp_path
        ).allowed is False

    def test_edit_is_evaluated_as_write(self, tmp_path):
        write_config(tmp_path, mode="enforce")

        assert enforcement.gate(
            "EDIT", ".env", home=tmp_path
        ).allowed is False
        assert enforcement.gate(
            "EDIT", "src/app.py", home=tmp_path
        ).allowed is True

    def test_network_uses_http_request_rules(self, tmp_path, monkeypatch):
        write_config(tmp_path, mode="enforce")
        rules_file = tmp_path / "rules.json"
        write_rules(
            rules_file,
            [
                {
                    "id": "allow-docs",
                    "action": "HTTP_REQUEST",
                    "target_pattern": "example.com",
                    "decision": "ALLOW",
                    "reason": "docs host is allowed",
                }
            ],
        )
        monkeypatch.setattr(rules_engine, "DEFAULT_RULES_FILE", rules_file)

        allowed = enforcement.gate(
            "NETWORK", "https://example.com/docs", home=tmp_path
        )
        blocked = enforcement.gate(
            "NETWORK", "https://unknown.example.net", home=tmp_path
        )

        assert allowed.allowed is True
        assert blocked.allowed is False

    def test_missing_target_fails_closed(self, tmp_path):
        write_config(tmp_path, mode="enforce")

        decision = enforcement.gate("RUN_COMMAND", "", home=tmp_path)

        assert decision.allowed is False
        assert decision.reason


class TestFailClosed:
    def test_policy_error_blocks_when_fail_closed(self, tmp_path, monkeypatch):
        import rules_engine

        write_config(tmp_path, mode="enforce")

        def explode(*args, **kwargs):
            raise RuntimeError("rules unavailable")

        monkeypatch.setattr(rules_engine, "decide_action", explode)

        decision = enforcement.gate("READ", "README.md", home=tmp_path)

        assert decision.allowed is False
        assert "policy" in (decision.reason or "").lower()

    def test_policy_error_allows_when_fail_closed_disabled(
        self, tmp_path, monkeypatch
    ):
        import rules_engine

        write_config(tmp_path, mode="enforce", fail_closed=False)

        def explode(*args, **kwargs):
            raise RuntimeError("rules unavailable")

        monkeypatch.setattr(rules_engine, "decide_action", explode)

        assert enforcement.gate(
            "READ", "README.md", home=tmp_path
        ).allowed is True

    def test_policy_error_never_blocks_in_audit(self, tmp_path, monkeypatch):
        import rules_engine

        def explode(*args, **kwargs):
            raise RuntimeError("rules unavailable")

        monkeypatch.setattr(rules_engine, "decide_action", explode)

        assert enforcement.gate(
            "READ", "README.md", home=tmp_path
        ).allowed is True


class TestConfig:
    def test_set_mode_preserves_other_keys(self, tmp_path):
        write_config(tmp_path, mode="audit", fail_closed=False, custom=1)

        path = enforcement.set_mode("enforce", home=tmp_path)

        stored = json.loads(path.read_text(encoding="utf-8"))
        assert stored["mode"] == "enforce"
        assert stored["fail_closed"] is False
        assert stored["custom"] == 1


def run_cli(args, home, cwd):
    env = os.environ.copy()
    env["LIMITLESS_HOME"] = str(home)
    env["NO_COLOR"] = "1"
    env["PYTHONPATH"] = os.pathsep.join(
        [str(PROJECT_ROOT), env.get("PYTHONPATH", "")]
    )

    return subprocess.run(
        [sys.executable, "-m", "limitless.cli", "enforce", "check", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )


class TestEnforceCli:
    def test_audit_check_reports_decision_without_blocking(self, tmp_path):
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()

        result = run_cli(
            ["--action", "READ", "--target", ".env", "--json"],
            tmp_path / "home",
            cwd,
        )

        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert payload["mode"] == "audit"
        assert payload["decision"] == "BLOCK"
        assert payload["allowed"] is True

    def test_enforce_check_reports_denial(self, tmp_path):
        home = tmp_path / "home"
        write_config(home, mode="enforce")
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()

        result = run_cli(
            ["--action", "READ", "--target", ".env", "--json"],
            home,
            cwd,
        )

        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert payload["mode"] == "enforce"
        assert payload["decision"] == "BLOCK"
        assert payload["allowed"] is False
