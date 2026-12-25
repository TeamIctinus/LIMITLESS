"""Tests for the OpenCode tracker plugin and dashboard ingestion."""

import json
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
PLUGIN = PROJECT_ROOT / "plugins" / "opencode" / "limitless-tracker.js"

sys.path.insert(0, str(PROJECT_ROOT))

os.environ.setdefault("LIMITLESS_DASHBOARD_WS", "0")

import dashboard_server  # noqa: E402
import event_schema  # noqa: E402

NODE = shutil.which("node")
SECRET = "sk-live-opencode-abcdefgh12345678"

ENFORCE_SCRIPT = textwrap.dedent(
    """
    import { pathToFileURL } from "node:url";

    const mod = await import(pathToFileURL(process.argv[2]).href);
    const event = JSON.parse(process.argv[3]);
    let handler = null;

    await mod.default.setup({
      tool: {
        hook: async (name, callback) => {
          handler = callback;
        },
      },
    });

    let error = null;

    try {
      await handler(event);
    } catch (caught) {
      error = String((caught && caught.message) || caught);
    }

    console.log(JSON.stringify({ error }));
    """
)

NODE_SCRIPT = textwrap.dedent(
    """
    import { pathToFileURL } from "node:url";
    import { readFileSync } from "node:fs";

    const mod = await import(pathToFileURL(process.argv[2]).href);
    const events = JSON.parse(readFileSync(process.argv[3], "utf8"));

    let hookName = null;
    let hookFn = null;
    await mod.default.setup({
      tool: {
        hook: async (name, fn) => {
          hookName = name;
          hookFn = fn;
        },
      },
    });

    for (const event of events) {
      mod.recordToolEvent(event);
    }

    if (hookFn) {
      hookFn({
        tool: "read",
        input: { filePath: "C:/hook.txt" },
        sessionID: "ses-hook",
      });
      // Malformed events must be ignored without throwing.
      hookFn({});
      hookFn({ tool: "" });
    }

    // A broken or absent hook API must not reject setup().
    await mod.default.setup({
      tool: {
        hook: async () => {
          throw new Error("hook registration failed");
        },
      },
    });
    await mod.default.setup({});

    console.log(JSON.stringify({ id: mod.default.id, hookName }));
    """
)


@pytest.fixture
def dashboard_logs(tmp_path, monkeypatch):
    events_dir = tmp_path / "events"
    events_dir.mkdir()

    sandbox_log = tmp_path / "sandbox_events.jsonl"
    security_log = tmp_path / "security_events.jsonl"
    session_log = tmp_path / "sandbox_sessions.jsonl"
    sandbox_log.write_text("", encoding="utf-8")
    security_log.write_text("", encoding="utf-8")
    session_log.write_text("", encoding="utf-8")

    monkeypatch.setattr(dashboard_server, "AGENT_EVENTS_DIR", events_dir)
    monkeypatch.setattr(dashboard_server, "EVENT_LOG", sandbox_log)
    monkeypatch.setattr(dashboard_server, "SECURITY_LOG", security_log)
    monkeypatch.setattr(dashboard_server, "SESSION_LOG", session_log)

    with dashboard_server._cache_lock:
        dashboard_server._jsonl_cache.clear()

    with dashboard_server._agent_cache_lock:
        dashboard_server._agent_jsonl_cache.clear()

    return events_dir


@pytest.mark.skipif(NODE is None, reason="Node.js is not available")
class TestOpenCodePlugin:
    def run_plugin(self, tmp_path, home, events):
        script = tmp_path / "run-plugin.mjs"
        script.write_text(NODE_SCRIPT, encoding="utf-8")
        events_file = tmp_path / "events-input.json"
        events_file.write_text(json.dumps(events), encoding="utf-8")

        env = os.environ.copy()
        env["LIMITLESS_HOME"] = str(home)

        result = subprocess.run(
            [NODE, str(script), str(PLUGIN), str(events_file)],
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )

        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout.strip().splitlines()[-1])

    def read_lines(self, home):
        path = home / "events" / "opencode.jsonl"
        return [
            event_schema.parse_event(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_setup_registers_v2_hook_and_records_mapped_events(self, tmp_path):
        home = tmp_path / "home"
        events = [
            {
                "tool": "bash",
                "input": {"command": f"echo {SECRET}"},
                "sessionID": "ses-1",
                "agent": "build",
                "messageID": "msg-1",
                "id": "call-1",
            },
            {
                "tool": "read",
                "input": {"filePath": "C:/work/a.txt"},
                "sessionID": "ses-1",
            },
            {
                "tool": "write",
                "input": {"filePath": "C:/work/b.txt"},
                "sessionID": "ses-1",
            },
            {
                "tool": "edit",
                "input": {"filePath": "C:/work/c.txt"},
                "sessionID": "ses-1",
            },
            {
                "tool": "webfetch",
                "input": {"url": "https://example.com/docs"},
                "sessionID": "ses-1",
            },
            {
                "tool": "websearch",
                "input": {"query": "opencode plugins"},
                "sessionID": "ses-1",
            },
            {
                "tool": "mystery",
                "input": {"api_key": SECRET, "path": "C:/work/d.txt"},
                "sessionID": "ses-1",
            },
        ]

        info = self.run_plugin(tmp_path, home, events)

        assert info == {"id": "limitless.tracker", "hookName": "execute.before"}

        lines = self.read_lines(home)
        assert [event.action for event in lines] == [
            "RUN_COMMAND",
            "READ",
            "WRITE",
            "EDIT",
            "NETWORK",
            "NETWORK",
            "TOOL",
            "READ",  # event written by the registered execute.before hook
        ]
        assert all(event.agent_id == "opencode" for event in lines)
        assert all(event.event_type == "tool_call" for event in lines)
        assert all(event.enforced is False for event in lines)
        assert lines[0].target == "echo [REDACTED]"
        assert lines[0].details["tool_name"] == "bash"
        assert lines[6].details["tool_name"] == "mystery"
        assert lines[6].details["tool_input"]["api_key"] == "[REDACTED]"
        assert lines[7].target == "C:/hook.txt"

        raw = (home / "events" / "opencode.jsonl").read_text(encoding="utf-8")
        assert SECRET not in raw
        assert "[REDACTED]" in raw

    def run_enforced_hook(self, tmp_path, home, event, env_extra):
        script = tmp_path / "run-enforce.mjs"
        script.write_text(ENFORCE_SCRIPT, encoding="utf-8")

        env = os.environ.copy()
        env["LIMITLESS_HOME"] = str(home)
        env["LIMITLESS_PYTHON"] = sys.executable
        env["PYTHONPATH"] = os.pathsep.join(
            [str(PROJECT_ROOT), env.get("PYTHONPATH", "")]
        )
        env.update(env_extra)

        result = subprocess.run(
            [NODE, str(script), str(PLUGIN), json.dumps(event)],
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
        )

        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout.strip().splitlines()[-1])
        log_path = home / "events" / "opencode.jsonl"
        events = [
            event_schema.parse_event(line)
            for line in log_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        return payload, events

    def test_enforce_denies_sensitive_read_and_records_it(self, tmp_path):
        home = tmp_path / "home"

        payload, events = self.run_enforced_hook(
            tmp_path,
            home,
            {
                "tool": "read",
                "input": {"filePath": "C:/repo/.env"},
                "sessionID": "ses-enforce",
            },
            {"LIMITLESS_MODE": "enforce"},
        )

        assert payload["error"]
        assert len(events) == 1
        event = events[0]
        assert event.action == "READ"
        assert event.decision == "BLOCK"
        assert event.enforced is True
        assert event.session_id == "ses-enforce"

    def test_enforce_allows_safe_read(self, tmp_path):
        home = tmp_path / "home"

        payload, events = self.run_enforced_hook(
            tmp_path,
            home,
            {
                "tool": "read",
                "input": {"filePath": "C:/repo/README.md"},
                "sessionID": "ses-enforce",
            },
            {"LIMITLESS_MODE": "enforce"},
        )

        assert payload["error"] is None
        assert len(events) == 1
        assert events[0].decision == "ALLOW"
        assert events[0].enforced is False

    def test_audit_mode_never_throws(self, tmp_path):
        home = tmp_path / "home"

        payload, events = self.run_enforced_hook(
            tmp_path,
            home,
            {
                "tool": "read",
                "input": {"filePath": "C:/repo/.env"},
                "sessionID": "ses-audit",
            },
            {},
        )

        assert payload["error"] is None
        assert len(events) == 1
        assert events[0].decision is None
        assert events[0].enforced is False

    def test_gate_failure_fails_closed(self, tmp_path):
        home = tmp_path / "home"

        payload, events = self.run_enforced_hook(
            tmp_path,
            home,
            {
                "tool": "read",
                "input": {"filePath": "C:/repo/README.md"},
                "sessionID": "ses-fail",
            },
            {
                "LIMITLESS_MODE": "enforce",
                "LIMITLESS_PYTHON": "limitless-missing-python",
            },
        )

        assert "policy check failed" in payload["error"].lower()
        assert len(events) == 1
        assert events[0].decision == "BLOCK"
        assert events[0].enforced is True

    def test_lines_are_accepted_by_dashboard_ingestion(
        self, tmp_path, dashboard_logs
    ):
        # The fixture points the dashboard at tmp_path/events; make the plugin
        # write to the same directory.
        home = tmp_path

        self.run_plugin(
            tmp_path,
            home,
            [
                {
                    "tool": "read",
                    "input": {"filePath": "C:/work/.env"},
                    "sessionID": "ses-dashboard",
                }
            ],
        )

        records = dashboard_server._load_agent_events()

        # The helper records the supplied event and then the registered hook's
        # read event.
        assert len(records) == 2
        record = records[0]
        assert record["_stream"] == "agent_events"
        assert record["agent_id"] == "opencode"
        assert record["requested_target"] == "C:/work/.env"
        assert record["security_decision"] is None
        assert record["enforced"] is False
