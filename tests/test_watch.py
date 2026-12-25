"""Tests for the terminal event watcher (no server, no browser)."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import event_schema  # noqa: E402
from limitless import watch as watch_mod  # noqa: E402


def write_event(home, agent, **fields):
    events_dir = home / "events"
    events_dir.mkdir(parents=True, exist_ok=True)
    path = events_dir / f"{agent}.jsonl"
    event = event_schema.new_event(agent, **fields)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(event.model_dump_json() + "\n")
    return path, event


class TestTail:
    def test_reads_only_new_lines(self, tmp_path):
        home = tmp_path / "home"
        path, event = write_event(
            home,
            "claude-code",
            action="READ",
            target="C:/repo/.env",
            decision="BLOCK",
            risk="HIGH",
            enforced=True,
        )
        state = watch_mod.WatchState()

        first = watch_mod.read_new_events(state, home=home)
        second = watch_mod.read_new_events(state, home=home)

        assert [item.event_id for item in first] == [event.event_id]
        assert second == []
        assert path.exists()

    def test_malformed_lines_are_skipped_without_losing_followers(
        self, tmp_path
    ):
        home = tmp_path / "home"
        path, event = write_event(home, "codex", action="RUN_COMMAND")
        with path.open("a", encoding="utf-8") as handle:
            handle.write("{not json}\n")
        write_event(home, "codex", action="NETWORK")

        state = watch_mod.WatchState()
        events = watch_mod.read_new_events(state, home=home)

        assert len(events) == 2
        assert events[0].event_id == event.event_id

    def test_truncated_file_is_reread(self, tmp_path):
        home = tmp_path / "home"
        path, _ = write_event(home, "opencode", action="READ")
        state = watch_mod.WatchState()
        watch_mod.read_new_events(state, home=home)

        path.write_text("", encoding="utf-8")
        _, replacement = write_event(home, "opencode", action="WRITE")

        events = watch_mod.read_new_events(state, home=home)

        assert [item.event_id for item in events] == [replacement.event_id]

    def test_missing_events_dir_returns_empty(self, tmp_path):
        state = watch_mod.WatchState()

        assert watch_mod.read_new_events(state, home=tmp_path) == []


class TestFormat:
    def test_formats_agent_action_target_and_enforcement(self):
        event = event_schema.new_event(
            "claude-code",
            action="READ",
            target="C:/repo/.env",
            decision="BLOCK",
            risk="HIGH",
            enforced=True,
        )

        line = watch_mod.format_event(event)

        assert "claude-code" in line
        assert "READ" in line
        assert "C:/repo/.env" in line
        assert "BLOCK" in line
        assert "ENFORCED" in line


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


class TestWatchCli:
    def test_once_prints_existing_events_and_exits(self, tmp_path):
        home = tmp_path / "home"
        write_event(
            home,
            "opencode",
            action="NETWORK",
            target="https://example.com",
            decision="ALLOW",
        )
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()

        result = run_cli(["watch", "--once"], home, cwd)

        assert result.returncode == 0, result.stderr
        assert "opencode" in result.stdout
        assert "https://example.com" in result.stdout
