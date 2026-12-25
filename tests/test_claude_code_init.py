"""Tests for ``limitless init claude-code``."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
HOOK_PATH = (PROJECT_ROOT / "hooks" / "claude_code_hook.py").resolve()
PRE_HOOK_PATH = (
    PROJECT_ROOT / "hooks" / "claude_code_pre_hook.py"
).resolve()
PYTHON_PATH = Path(sys.executable)


def run_cli(args, cwd, home=None):
    env = os.environ.copy()
    env["NO_COLOR"] = "1"
    env["PYTHONPATH"] = os.pathsep.join(
        [str(PROJECT_ROOT), env.get("PYTHONPATH", "")]
    )

    if home is not None:
        env["LIMITLESS_HOME"] = str(home)

    return subprocess.run(
        [sys.executable, "-m", "limitless.cli", "init", "claude-code", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )


@pytest.fixture
def outside_repo(tmp_path):
    cwd = tmp_path / "elsewhere"
    cwd.mkdir()
    return cwd


def hook_commands(settings, event="PostToolUse"):
    commands = []

    for group in settings.get("hooks", {}).get(event, []):
        for hook in group.get("hooks", []):
            if isinstance(hook, dict) and isinstance(hook.get("command"), str):
                commands.append(hook["command"])

    return commands


class TestInitCreatesAndMerges:
    def test_hook_command_uses_unresolved_sys_executable(
        self, tmp_path, outside_repo
    ):
        settings = tmp_path / "settings.json"

        result = run_cli(["--settings", str(settings)], outside_repo)

        assert result.returncode == 0, result.stdout + result.stderr
        payload = json.loads(settings.read_text(encoding="utf-8"))
        command = hook_commands(payload)[0]
        assert command.startswith(f'"{sys.executable}" ')

    def test_installed_hook_command_records_event_outside_repo(
        self, tmp_path, outside_repo
    ):
        settings = tmp_path / "settings.json"
        home = tmp_path / "limitless-home"

        result = run_cli(
            ["--settings", str(settings)], outside_repo, home=home
        )

        assert result.returncode == 0, result.stdout + result.stderr
        payload = json.loads(settings.read_text(encoding="utf-8"))
        command = hook_commands(payload)[0]
        fixture = PROJECT_ROOT / "tests" / "fixtures" / "claude_code"
        hook_input = (fixture / "post_tool_use_read.json").read_text(
            encoding="utf-8"
        )
        env = os.environ.copy()
        env["LIMITLESS_HOME"] = str(home)

        run = subprocess.run(
            command,
            shell=True,
            input=hook_input,
            cwd=str(outside_repo),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
        )

        assert run.returncode == 0, run.stderr
        events_path = home / "events" / "claude-code.jsonl"
        lines = [
            line
            for line in events_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert len(lines) == 1

    def test_creates_settings_and_installs_absolute_hook(
        self, tmp_path, outside_repo
    ):
        settings = tmp_path / "claude" / "settings.json"

        result = run_cli(["--settings", str(settings)], outside_repo)

        assert result.returncode == 0, result.stdout + result.stderr
        payload = json.loads(settings.read_text(encoding="utf-8"))
        commands = hook_commands(payload)
        assert len(commands) == 1

        command = commands[0]
        assert str(PYTHON_PATH) in command
        assert str(HOOK_PATH) in command
        assert Path(PYTHON_PATH).is_absolute()
        assert Path(HOOK_PATH).is_absolute()

        entry = payload["hooks"]["PostToolUse"][0]
        assert entry["matcher"] == "*"
        assert entry["hooks"][0]["type"] == "command"

    def test_merges_non_destructively(self, tmp_path, outside_repo):
        settings = tmp_path / "settings.json"
        original = {
            "theme": "dark",
            "permissions": {"allow": ["Read"]},
            "hooks": {
                "PostToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "echo existing",
                            }
                        ],
                    }
                ]
            },
        }
        settings.write_text(
            json.dumps(original, indent=2),
            encoding="utf-8",
        )

        result = run_cli(["--settings", str(settings)], outside_repo)

        assert result.returncode == 0, result.stdout + result.stderr
        payload = json.loads(settings.read_text(encoding="utf-8"))
        assert payload["theme"] == "dark"
        assert payload["permissions"] == {"allow": ["Read"]}
        assert payload["hooks"]["PostToolUse"][0] == original["hooks"][
            "PostToolUse"
        ][0]
        assert len(payload["hooks"]["PostToolUse"]) == 2
        assert "echo existing" in hook_commands(payload)[0]

    def test_empty_file_is_treated_as_empty_settings(
        self, tmp_path, outside_repo
    ):
        settings = tmp_path / "settings.json"
        settings.write_text("", encoding="utf-8")

        result = run_cli(["--settings", str(settings)], outside_repo)

        assert result.returncode == 0, result.stdout + result.stderr
        payload = json.loads(settings.read_text(encoding="utf-8"))
        assert len(hook_commands(payload)) == 1

    def test_creates_missing_parent_directories(self, tmp_path, outside_repo):
        settings = tmp_path / "deep" / "nested" / "settings.json"

        result = run_cli(["--settings", str(settings)], outside_repo)

        assert result.returncode == 0
        assert settings.exists()


class TestInitIdempotencyAndBackups:
    def test_second_run_does_not_duplicate(self, tmp_path, outside_repo):
        settings = tmp_path / "settings.json"

        first = run_cli(["--settings", str(settings)], outside_repo)
        second = run_cli(["--settings", str(settings)], outside_repo)

        assert first.returncode == 0
        assert second.returncode == 0
        assert "already installed" in second.stdout
        payload = json.loads(settings.read_text(encoding="utf-8"))
        assert len(hook_commands(payload)) == 1

    def test_backup_created_before_first_modification(
        self, tmp_path, outside_repo
    ):
        settings = tmp_path / "settings.json"
        original = '{"theme": "dark"}\n'
        settings.write_text(original, encoding="utf-8")

        result = run_cli(["--settings", str(settings)], outside_repo)

        assert result.returncode == 0
        backups = sorted(
            tmp_path.glob("settings.json.limitless-backup-*")
        )
        assert len(backups) == 1
        assert backups[0].read_text(encoding="utf-8") == original

    def test_second_run_does_not_create_another_backup(
        self, tmp_path, outside_repo
    ):
        settings = tmp_path / "settings.json"
        settings.write_text('{"theme": "dark"}\n', encoding="utf-8")

        run_cli(["--settings", str(settings)], outside_repo)
        run_cli(["--settings", str(settings)], outside_repo)

        backups = sorted(
            tmp_path.glob("settings.json.limitless-backup-*")
        )
        assert len(backups) == 1


class TestEnforceInstall:
    def test_enforce_installs_pre_and_post_hooks_and_config(
        self, tmp_path, outside_repo
    ):
        settings = tmp_path / "settings.json"
        home = tmp_path / "limitless-home"

        result = run_cli(
            ["--settings", str(settings), "--enforce"],
            outside_repo,
            home=home,
        )

        assert result.returncode == 0, result.stdout + result.stderr
        payload = json.loads(settings.read_text(encoding="utf-8"))
        post = hook_commands(payload)
        pre = hook_commands(payload, "PreToolUse")
        assert len(post) == 1
        assert len(pre) == 1
        assert str(HOOK_PATH) in post[0]
        assert str(PRE_HOOK_PATH) in pre[0]
        assert pre[0] != post[0]

        config = json.loads((home / "config.json").read_text(encoding="utf-8"))
        assert config["mode"] == "enforce"
        assert config["fail_closed"] is True

    def test_default_install_stays_audit(self, tmp_path, outside_repo):
        settings = tmp_path / "settings.json"
        home = tmp_path / "limitless-home"

        result = run_cli(
            ["--settings", str(settings)], outside_repo, home=home
        )

        assert result.returncode == 0
        payload = json.loads(settings.read_text(encoding="utf-8"))
        assert hook_commands(payload, "PreToolUse") == []
        assert not (home / "config.json").exists()

    def test_enforce_is_idempotent(self, tmp_path, outside_repo):
        settings = tmp_path / "settings.json"
        home = tmp_path / "limitless-home"

        run_cli(
            ["--settings", str(settings), "--enforce"],
            outside_repo,
            home=home,
        )
        second = run_cli(
            ["--settings", str(settings), "--enforce"],
            outside_repo,
            home=home,
        )

        assert second.returncode == 0
        assert "already installed" in second.stdout
        payload = json.loads(settings.read_text(encoding="utf-8"))
        assert len(hook_commands(payload)) == 1
        assert len(hook_commands(payload, "PreToolUse")) == 1
        config = json.loads((home / "config.json").read_text(encoding="utf-8"))
        assert config["mode"] == "enforce"

    def test_enforce_dry_run_writes_nothing(self, tmp_path, outside_repo):
        settings = tmp_path / "deep" / "settings.json"
        home = tmp_path / "limitless-home"

        result = run_cli(
            ["--settings", str(settings), "--enforce", "--dry-run"],
            outside_repo,
            home=home,
        )

        assert result.returncode == 0
        assert "claude_code_pre_hook.py" in result.stdout
        assert not settings.exists()
        assert not (home / "config.json").exists()


class TestInitDryRunAndRefusal:
    def test_dry_run_changes_nothing(self, tmp_path, outside_repo):
        settings = tmp_path / "settings.json"
        original = '{"theme": "dark"}\n'
        settings.write_text(original, encoding="utf-8")

        result = run_cli(
            ["--settings", str(settings), "--dry-run"],
            outside_repo,
        )

        assert result.returncode == 0
        assert "Dry run" in result.stdout
        assert "claude_code_hook.py" in result.stdout
        assert settings.read_text(encoding="utf-8") == original
        assert list(tmp_path.glob("settings.json.limitless-backup-*")) == []

    def test_dry_run_on_missing_file_changes_nothing(
        self, tmp_path, outside_repo
    ):
        settings = tmp_path / "deep" / "settings.json"

        result = run_cli(
            ["--settings", str(settings), "--dry-run"],
            outside_repo,
        )

        assert result.returncode == 0
        assert not settings.exists()
        assert not settings.parent.exists()

    def test_unparseable_settings_is_refused(self, tmp_path, outside_repo):
        settings = tmp_path / "settings.json"
        original = '{"theme": "dark",'
        settings.write_text(original, encoding="utf-8")

        result = run_cli(["--settings", str(settings)], outside_repo)

        assert result.returncode == 1
        assert "Refusing" in result.stdout
        assert settings.read_text(encoding="utf-8") == original
        assert list(tmp_path.glob("settings.json.limitless-backup-*")) == []

    def test_non_object_settings_is_refused(self, tmp_path, outside_repo):
        settings = tmp_path / "settings.json"
        original = "[]\n"
        settings.write_text(original, encoding="utf-8")

        result = run_cli(["--settings", str(settings)], outside_repo)

        assert result.returncode == 1
        assert "Refusing" in result.stdout
        assert settings.read_text(encoding="utf-8") == original

    def test_malformed_hooks_shape_is_refused(self, tmp_path, outside_repo):
        settings = tmp_path / "settings.json"
        original = '{"hooks": {"PostToolUse": {}}}\n'
        settings.write_text(original, encoding="utf-8")

        result = run_cli(["--settings", str(settings)], outside_repo)

        assert result.returncode == 1
        assert "Refusing" in result.stdout
        assert settings.read_text(encoding="utf-8") == original
