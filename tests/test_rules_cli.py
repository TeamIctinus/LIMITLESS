"""Tests for browser-free enforcement-mode and rule commands."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent


def run_cli(args, home, cwd):
    env = os.environ.copy()
    env["LIMITLESS_HOME"] = str(home)
    env["NO_COLOR"] = "1"
    env["PYTHONPATH"] = os.pathsep.join(
        [str(PROJECT_ROOT), env.get("PYTHONPATH", "")]
    )

    return subprocess.run(
        [sys.executable, "-m", "limitless.cli", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )


@pytest.fixture
def cwd(tmp_path):
    path = tmp_path / "elsewhere"
    path.mkdir()
    return path


class TestEnforceModeCli:
    def test_show_defaults_to_audit(self, tmp_path, cwd):
        result = run_cli(["enforce", "mode"], tmp_path / "home", cwd)

        assert result.returncode == 0, result.stderr
        assert "mode=audit" in result.stdout

    def test_set_mode_writes_config(self, tmp_path, cwd):
        home = tmp_path / "home"

        result = run_cli(["enforce", "mode", "enforce"], home, cwd)

        assert result.returncode == 0, result.stderr
        stored = json.loads((home / "config.json").read_text(encoding="utf-8"))
        assert stored["mode"] == "enforce"
        assert stored["fail_closed"] is True

    def test_invalid_mode_is_rejected(self, tmp_path, cwd):
        result = run_cli(["enforce", "mode", "banana"], tmp_path / "home", cwd)

        assert result.returncode == 1
        assert "audit" in result.stdout.lower()
        assert "enforce" in result.stdout.lower()


class TestRulesCli:
    def add(self, rules_file, cwd, **overrides):
        args = [
            "rules",
            "add",
            "--id",
            overrides.get("id", "block-env"),
            "--action",
            overrides.get("action", "READ"),
            "--target",
            overrides.get("target", ".env"),
            "--decision",
            overrides.get("decision", "BLOCK"),
            "--reason",
            overrides.get("reason", "no env reads"),
            "--risk",
            overrides.get("risk", "HIGH"),
            "--rules",
            str(rules_file),
        ]
        return run_cli(args, rules_file.parent / "home", cwd)

    def test_add_then_list_then_remove(self, tmp_path, cwd):
        rules_file = tmp_path / "rules.json"

        added = self.add(rules_file, cwd)
        assert added.returncode == 0, added.stdout + added.stderr
        stored = json.loads(rules_file.read_text(encoding="utf-8"))
        assert stored["rules"][0]["id"] == "block-env"

        listed = run_cli(
            ["rules", "list", "--rules", str(rules_file), "--json"],
            tmp_path / "home",
            cwd,
        )
        assert listed.returncode == 0, listed.stderr
        payload = json.loads(listed.stdout)
        assert payload["block-env"]["decision"] == "BLOCK"

        removed = run_cli(
            ["rules", "remove", "block-env", "--rules", str(rules_file)],
            tmp_path / "home",
            cwd,
        )
        assert removed.returncode == 0, removed.stderr
        stored = json.loads(rules_file.read_text(encoding="utf-8"))
        assert stored["rules"] == []

    def test_invalid_decision_is_rejected(self, tmp_path, cwd):
        rules_file = tmp_path / "rules.json"

        result = self.add(rules_file, cwd, decision="MAYBE")

        assert result.returncode == 1
        assert "decision" in result.stdout.lower()

    def test_removing_unknown_rule_fails(self, tmp_path, cwd):
        rules_file = tmp_path / "rules.json"
        rules_file.write_text('{"version": "1.0", "rules": []}', encoding="utf-8")

        result = run_cli(
            ["rules", "remove", "missing", "--rules", str(rules_file)],
            tmp_path / "home",
            cwd,
        )

        assert result.returncode == 1
        assert "missing" in result.stdout
