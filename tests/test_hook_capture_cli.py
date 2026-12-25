"""Tests for ``limitless hook capture``."""

import json
import os
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent
FIXTURE = (
    Path(__file__).parent
    / "fixtures"
    / "claude_code"
    / "post_tool_use_bash.json"
)


def run_capture(payload, home, cwd):
    env = os.environ.copy()
    env["LIMITLESS_HOME"] = str(home)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(PROJECT_ROOT), env.get("PYTHONPATH", "")]
    )

    return subprocess.run(
        [sys.executable, "-m", "limitless.cli", "hook", "capture"],
        input=payload,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        timeout=60,
    )


class TestHookCapture:
    def test_writes_payload_verbatim(self, tmp_path):
        home = tmp_path / "home"
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()
        payload = FIXTURE.read_bytes()

        result = run_capture(payload, home, cwd)

        assert result.returncode == 0, result.stderr
        captured = list((home / "captured").glob("*.json"))
        assert len(captured) == 1
        assert captured[0].read_bytes() == payload
        assert json.loads(captured[0].read_text(encoding="utf-8"))["tool_name"] == (
            "Bash"
        )

    def test_rejects_garbage_without_writing(self, tmp_path):
        home = tmp_path / "home"
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()

        result = run_capture(b"{not json", home, cwd)

        assert result.returncode == 1
        assert not (home / "captured").exists()

    def test_rejects_non_object_payload(self, tmp_path):
        home = tmp_path / "home"
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()

        result = run_capture(b"[1, 2, 3]", home, cwd)

        assert result.returncode == 1
        assert not (home / "captured").exists()
