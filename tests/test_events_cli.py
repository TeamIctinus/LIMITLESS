"""CLI tests for ``limitless events``, run from outside the repository."""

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
def outside_repo(tmp_path):
    cwd = tmp_path / "elsewhere"
    cwd.mkdir()
    return cwd


class TestEventsPath:
    def test_events_path_prints_directory(self, tmp_path, outside_repo):
        home = tmp_path / "home"
        result = run_cli(["events", "path", "--json"], home, outside_repo)

        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert Path(payload["path"]) == home / "events"

    def test_events_path_for_agent_is_sanitized(
        self, tmp_path, outside_repo
    ):
        home = tmp_path / "home"
        result = run_cli(
            ["events", "path", "--agent", "team agent!", "--json"],
            home,
            outside_repo,
        )

        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert Path(payload["path"]) == home / "events" / "team_agent_.jsonl"

    def test_events_path_rejects_traversal(self, tmp_path, outside_repo):
        home = tmp_path / "home"
        result = run_cli(
            ["events", "path", "--agent", "../escape"],
            home,
            outside_repo,
        )

        assert result.returncode == 1
        assert "path separators" in result.stdout


class TestEventsEmit:
    def test_emit_writes_event_and_prints_json(self, tmp_path, outside_repo):
        home = tmp_path / "home"
        result = run_cli(
            [
                "events",
                "emit",
                "--agent",
                "cli-agent",
                "--type",
                "tool_call",
                "--action",
                "read",
                "--target",
                ".env",
                "--decision",
                "block",
                "--risk",
                "high",
                "--reason",
                "sensitive file",
                "--session",
                "session-1",
                "--details",
                '{"resource_type": "file"}',
                "--json",
            ],
            home,
            outside_repo,
        )

        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        event = payload["event"]

        assert event["agent_id"] == "cli-agent"
        assert event["event_type"] == "tool_call"
        assert event["action"] == "READ"
        assert event["target"] == ".env"
        assert event["decision"] == "BLOCK"
        assert event["risk"] == "HIGH"
        assert event["session_id"] == "session-1"
        assert event["details"] == {"resource_type": "file"}

        path = Path(payload["path"])
        assert path == home / "events" / "cli-agent.jsonl"
        stored = json.loads(path.read_text(encoding="utf-8").strip())
        assert stored["event_id"] == event["event_id"]

    def test_emit_appends_to_existing_file(self, tmp_path, outside_repo):
        home = tmp_path / "home"

        for target in ("one.txt", "two.txt"):
            result = run_cli(
                [
                    "events",
                    "emit",
                    "--agent",
                    "cli-agent",
                    "--target",
                    target,
                    "--json",
                ],
                home,
                outside_repo,
            )
            assert result.returncode == 0, result.stderr

        lines = (home / "events" / "cli-agent.jsonl").read_text(
            encoding="utf-8"
        ).splitlines()
        assert len(lines) == 2
        assert [json.loads(line)["target"] for line in lines] == [
            "one.txt",
            "two.txt",
        ]

    def test_emit_rejects_invalid_details_json(
        self, tmp_path, outside_repo
    ):
        home = tmp_path / "home"
        result = run_cli(
            [
                "events",
                "emit",
                "--agent",
                "cli-agent",
                "--details",
                "{not json}",
            ],
            home,
            outside_repo,
        )

        assert result.returncode == 1
        assert "Invalid --details JSON" in result.stdout
        assert not (home / "events").exists()

    def test_emit_rejects_non_object_details(self, tmp_path, outside_repo):
        home = tmp_path / "home"
        result = run_cli(
            [
                "events",
                "emit",
                "--agent",
                "cli-agent",
                "--details",
                "[1, 2, 3]",
            ],
            home,
            outside_repo,
        )

        assert result.returncode == 1
        assert "must be a JSON object" in result.stdout
