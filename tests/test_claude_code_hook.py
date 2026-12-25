"""Tests for the Claude Code PostToolUse hook."""

import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
HOOK_PATH = PROJECT_ROOT / "hooks" / "claude_code_hook.py"
FIXTURES = Path(__file__).parent / "fixtures" / "claude_code"

sys.path.insert(0, str(PROJECT_ROOT))

import event_schema  # noqa: E402
import rules_engine  # noqa: E402


def fixture(name):
    return FIXTURES / name


def load_fixture(name):
    return json.loads(fixture(name).read_text(encoding="utf-8"))


def run_hook(payload, home, cwd):
    env = os.environ.copy()
    env["LIMITLESS_HOME"] = str(home)

    return subprocess.run(
        [str(Path(sys.executable).resolve()), str(HOOK_PATH)],
        input=payload,
        cwd=str(cwd),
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


class TestHookMapping:
    @pytest.mark.parametrize(
        "fixture_name,action,target",
        [
            (
                "post_tool_use_bash.json",
                "RUN_COMMAND",
                "pytest -q",
            ),
            (
                "post_tool_use_read.json",
                "READ",
                "/home/dev/project/.env",
            ),
            (
                "post_tool_use_edit.json",
                "EDIT",
                "/home/dev/project/src/app.py",
            ),
            (
                "post_tool_use_write.json",
                "WRITE",
                "/home/dev/project/notes.txt",
            ),
            (
                "post_tool_use_web_fetch.json",
                "NETWORK",
                "https://example.com/docs",
            ),
            (
                "post_tool_use_web_search.json",
                "NETWORK",
                "Claude Code PostToolUse hook input",
            ),
            (
                "post_tool_use_unknown.json",
                "TOOL",
                "/home/dev/project/data.txt",
            ),
        ],
    )
    def test_fixture_is_mapped_to_one_event(
        self, tmp_path, fixture_name, action, target
    ):
        home = tmp_path / "home"
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()
        payload = fixture(fixture_name).read_bytes()
        source = load_fixture(fixture_name)

        result = run_hook(payload, home, cwd)

        assert result.returncode == 0
        assert result.stdout == b""
        events = read_events(home)
        assert len(events) == 1
        event = events[0]
        assert event.agent_id == "claude-code"
        assert event.session_id == source["session_id"]
        assert event.action == action
        assert event.target == target
        assert event.enforced is False
        assert event.details["tool_name"] == source["tool_name"]
        assert event.details["tool_input"] == source["tool_input"]
        assert event.details["cwd"] == source["cwd"]

        if "tool_use_id" in source:
            assert event.details["tool_use_id"] == source["tool_use_id"]

    def test_unknown_tool_keeps_raw_name_in_details(self, tmp_path):
        home = tmp_path / "home"
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()
        source = load_fixture("post_tool_use_unknown.json")

        result = run_hook(
            fixture("post_tool_use_unknown.json").read_bytes(),
            home,
            cwd,
        )

        assert result.returncode == 0
        event = read_events(home)[0]
        assert event.action == "TOOL"
        assert event.details["tool_name"] == source["tool_name"]

    def test_garbage_stdin_exits_zero_without_event(self, tmp_path):
        home = tmp_path / "home"
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()

        result = run_hook(b"{not json", home, cwd)

        assert result.returncode == 0
        assert result.stdout == b""
        assert read_events(home) == []

    def test_non_object_json_exits_zero_without_event(self, tmp_path):
        home = tmp_path / "home"
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()

        result = run_hook(b"[1, 2, 3]", home, cwd)

        assert result.returncode == 0
        assert read_events(home) == []

    def test_empty_stdin_exits_zero_without_event(self, tmp_path):
        home = tmp_path / "home"
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()

        result = run_hook(b"", home, cwd)

        assert result.returncode == 0
        assert result.stdout == b""
        assert not (home / "events").exists()

    def test_non_post_tool_use_event_is_ignored(self, tmp_path):
        home = tmp_path / "home"
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()
        payload = load_fixture("post_tool_use_bash.json")
        payload["hook_event_name"] = "PreToolUse"

        result = run_hook(json.dumps(payload).encode("utf-8"), home, cwd)

        assert result.returncode == 0
        assert read_events(home) == []


class TestHookFailureIsolation:
    def load_hook_module(self):
        spec = importlib.util.spec_from_file_location(
            "limitless_claude_code_hook",
            HOOK_PATH,
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_rules_engine_failure_leaves_decision_none(
        self, tmp_path, monkeypatch, capsys
    ):
        home = tmp_path / "home"
        monkeypatch.setenv("LIMITLESS_HOME", str(home))

        def explode(*args, **kwargs):
            raise RuntimeError("rules unavailable")

        monkeypatch.setattr(rules_engine, "decide_action", explode)
        hook = self.load_hook_module()
        payload = fixture("post_tool_use_bash.json").read_bytes()
        monkeypatch.setattr(
            sys,
            "stdin",
            io.TextIOWrapper(io.BytesIO(payload), encoding="utf-8"),
        )

        assert hook.main() == 0

        captured = capsys.readouterr()
        assert captured.out == ""
        events = read_events(home)
        assert len(events) == 1
        assert events[0].decision is None
        assert events[0].risk is None
        assert events[0].reason is None
        assert events[0].enforced is False
