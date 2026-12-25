"""Tests for Codex rollout ingestion, cursor handling, and CLI wiring."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import event_schema  # noqa: E402
from ingest import codex_ingest  # noqa: E402

zstandard = pytest.importorskip("zstandard")

TS = "2026-12-10T10:00:00Z"


def rec(record_type, payload, timestamp=TS):
    return {"type": record_type, "timestamp": timestamp, "payload": payload}


def session_meta(session_id):
    return rec(
        "session_meta",
        {
            "session_id": session_id,
            "id": session_id,
            "cwd": "C:/work",
            "originator": "Codex Desktop",
        },
    )


def item_completed(item):
    return rec(
        "event_msg",
        {"type": "item_completed", "item": item},
    )


def write_rollout(path, records, *, raw_extra=b"", compressed=True):
    text = "\n".join(json.dumps(record) for record in records) + "\n"
    raw = text.encode("utf-8") + raw_extra

    if compressed:
        path.write_bytes(zstandard.ZstdCompressor().compress(raw))
    else:
        path.write_bytes(raw)

    return path


def read_events(home):
    directory = event_schema.events_dir(home)
    events = []

    for path in sorted(directory.glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                events.append(event_schema.parse_event(line))

    return events


class TestResponseItemMapping:
    def test_tool_names_map_to_canonical_actions(self, tmp_path):
        home = tmp_path / "home"
        sessions = tmp_path / "sessions"
        sessions.mkdir()
        records = [
            session_meta("session-1"),
            rec(
                "response_item",
                {
                    "type": "function_call",
                    "name": "shell",
                    "arguments": json.dumps({"cmd": "echo hi"}),
                    "call_id": "call-1",
                },
            ),
            rec(
                "response_item",
                {
                    "type": "function_call",
                    "name": "read_file",
                    "arguments": json.dumps({"path": "/tmp/a.txt"}),
                },
            ),
            rec(
                "response_item",
                {
                    "type": "function_call",
                    "name": "write_file",
                    "arguments": json.dumps({"file_path": "/tmp/b.txt"}),
                },
            ),
            rec(
                "response_item",
                {
                    "type": "function_call",
                    "name": "apply_patch",
                    "arguments": json.dumps(
                        {
                            "patch": (
                                "*** Begin Patch\n"
                                "*** Add File: /tmp/new.txt\n"
                                "+hello\n"
                                "*** Update File: /tmp/edit.txt\n"
                                "@@\n"
                                "-old\n"
                                "+new\n"
                                "*** End Patch"
                            )
                        }
                    ),
                },
            ),
            rec(
                "response_item",
                {
                    "type": "function_call",
                    "name": "web_search",
                    "arguments": json.dumps({"query": "security docs"}),
                },
            ),
            rec(
                "response_item",
                {
                    "type": "function_call",
                    "name": "mystery_tool",
                    "arguments": json.dumps({"foo": "bar"}),
                },
            ),
        ]
        write_rollout(sessions / "rollout-2026-12-10T10-00-00-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.jsonl.zst", records)

        report = codex_ingest.run_codex_ingest(sessions=sessions, home=home)
        events = read_events(home)

        assert report.errors == []
        assert report.events_written == 7
        assert [event.action for event in events] == [
            "RUN_COMMAND",
            "READ",
            "WRITE",
            "WRITE",
            "EDIT",
            "NETWORK",
            "TOOL",
        ]
        assert events[0].target == "echo hi"
        assert events[1].target == "/tmp/a.txt"
        assert events[2].target == "/tmp/b.txt"
        assert events[3].target == "/tmp/new.txt"
        assert events[4].target == "/tmp/edit.txt"
        assert events[5].target == "security docs"
        assert events[6].details["raw_type"] == "mystery_tool"
        assert all(event.agent_id == "codex" for event in events)
        assert all(event.session_id == "session-1" for event in events)

    def test_exec_custom_tool_call_parses_embedded_command(self, tmp_path):
        home = tmp_path / "home"
        sessions = tmp_path / "sessions"
        sessions.mkdir()
        write_rollout(
            sessions / "rollout.jsonl.zst",
            [
                session_meta("session-exec"),
                rec(
                    "response_item",
                    {
                        "type": "custom_tool_call",
                        "name": "exec",
                        "input": (
                            'const r = await tools.exec_command('
                            '{"cmd":"echo embedded","workdir":"C:/w"}); '
                            "text(r.output);"
                        ),
                    },
                ),
                rec(
                    "response_item",
                    {
                        "type": "custom_tool_call",
                        "name": "exec",
                        "input": (
                            'const patch = "*** Begin Patch\\n'
                            '*** Add File: a.txt\\n+hi\\n'
                            '*** End Patch";'
                        ),
                    },
                ),
            ],
        )

        codex_ingest.run_codex_ingest(sessions=sessions, home=home)
        events = read_events(home)

        assert [event.action for event in events] == ["RUN_COMMAND", "WRITE"]
        assert events[0].target == "echo embedded"
        assert events[1].target == "a.txt"


class TestStructuredItemMapping:
    def test_structured_items_are_used_without_double_counting(self, tmp_path):
        home = tmp_path / "home"
        sessions = tmp_path / "sessions"
        sessions.mkdir()
        records = [
            session_meta("session-structured"),
            # The raw call is present but the structured item is authoritative.
            rec(
                "response_item",
                {
                    "type": "custom_tool_call",
                    "name": "exec",
                    "input": 'const r = await tools.exec_command({"cmd":"ignored"});',
                },
            ),
            item_completed(
                {
                    "type": "CommandExecution",
                    "id": "exec-1",
                    "command": ["pwsh", "-Command", "Get-ChildItem"],
                    "cwd": "file:///C:/work",
                    "parsed_cmd": [{"type": "unknown"}],
                    "status": "completed",
                    "exit_code": 0,
                    "source": "unified_exec_startup",
                    "process_id": "42",
                }
            ),
            item_completed(
                {
                    "type": "FileChange",
                    "id": "exec-2",
                    "changes": {
                        "C:/work/new.txt": {"type": "add", "content": "x"},
                        "C:/work/old.txt": {"type": "update", "content": "y"},
                    },
                    "status": "completed",
                }
            ),
            item_completed(
                {
                    "type": "McpToolCall",
                    "id": "exec-3",
                    "server": "browser",
                    "tool": "search",
                    "arguments": {"query": "mcp query"},
                    "status": "completed",
                }
            ),
            item_completed(
                {
                    "type": "Extension",
                    "id": "exec-4",
                    "kind": "web.search",
                    "query": "extension query",
                    "action": {"type": "search"},
                    "results": [{}, {}],
                }
            ),
            item_completed(
                {
                    "type": "ImageView",
                    "id": "exec-5",
                    "path": "C:/work/image.png",
                }
            ),
        ]
        write_rollout(sessions / "rollout.jsonl.zst", records)

        codex_ingest.run_codex_ingest(sessions=sessions, home=home)
        events = read_events(home)

        assert [event.action for event in events] == [
            "RUN_COMMAND",
            "WRITE",
            "EDIT",
            "NETWORK",
            "NETWORK",
            "READ",
        ]
        assert events[0].target == "pwsh -Command Get-ChildItem"
        assert events[1].target == "C:/work/new.txt"
        assert events[2].target == "C:/work/old.txt"
        assert events[3].target == "mcp query"
        assert events[3].details["raw_type"] == "browser.search"
        assert events[4].target == "extension query"
        assert events[5].target == "C:/work/image.png"


class TestRobustness:
    def test_unknown_and_malformed_records_are_counted_not_fatal(
        self, tmp_path
    ):
        home = tmp_path / "home"
        sessions = tmp_path / "sessions"
        sessions.mkdir()
        write_rollout(
            sessions / "rollout.jsonl.zst",
            [
                session_meta("session-robust"),
                {"type": "mystery_record", "payload": {"x": 1}},
                rec(
                    "response_item",
                    {
                        "type": "function_call",
                        "name": "read_file",
                        "arguments": json.dumps({"path": "/tmp/ok"}),
                    },
                ),
            ],
            raw_extra=b"{not valid json}\n",
        )

        report = codex_ingest.run_codex_ingest(sessions=sessions, home=home)

        assert report.files_failed == 0
        assert report.events_written == 1
        assert report.unknown_records == 2  # unknown top-level + malformed line
        assert len(read_events(home)) == 1

    def test_corrupt_compressed_file_is_recorded_and_skipped(self, tmp_path):
        home = tmp_path / "home"
        sessions = tmp_path / "sessions"
        sessions.mkdir()
        bad = sessions / "rollout-bad.jsonl.zst"
        bad.write_bytes(b"this is not zstd")
        write_rollout(
            sessions / "rollout-good.jsonl.zst",
            [
                session_meta("session-good"),
                rec(
                    "response_item",
                    {
                        "type": "function_call",
                        "name": "shell",
                        "arguments": json.dumps({"cmd": "echo good"}),
                    },
                ),
            ],
        )

        first = codex_ingest.run_codex_ingest(sessions=sessions, home=home)

        assert first.files_failed == 1
        assert first.events_written == 1
        cursor = codex_ingest.load_cursor(home)
        bad_entry = cursor["files"][str(bad.resolve())]
        assert "error" in bad_entry

        second = codex_ingest.run_codex_ingest(sessions=sessions, home=home)
        assert second.files_failed == 0
        assert second.files_skipped == 2

        fresh = codex_ingest.run_codex_ingest(
            sessions=sessions, home=home, fresh=True
        )
        assert fresh.files_failed == 1
        assert fresh.events_written == 0
        assert fresh.events_existing == 1

    def test_unknown_nested_tool_records_map_to_tool(self, tmp_path):
        home = tmp_path / "home"
        sessions = tmp_path / "sessions"
        sessions.mkdir()
        write_rollout(
            sessions / "rollout.jsonl.zst",
            [
                session_meta("session-unknown-tools"),
                rec(
                    "response_item",
                    {
                        "type": "future_tool_call",
                        "name": "future",
                        "arguments": {"path": "/tmp/future"},
                    },
                ),
                item_completed(
                    {
                        "type": "FutureStructuredTool",
                        "id": "future-1",
                        "path": "/tmp/structured",
                    }
                ),
            ],
        )

        report = codex_ingest.run_codex_ingest(sessions=sessions, home=home)
        events = read_events(home)

        assert report.unknown_records == 2
        assert [event.action for event in events] == ["TOOL", "TOOL"]
        assert events[0].details["raw_type"] == "future_tool_call"
        assert events[1].details["raw_type"] == "FutureStructuredTool"
        assert events[0].target == "/tmp/future"
        assert events[1].target == "/tmp/structured"

    def test_session_id_falls_back_to_filename_uuid(self, tmp_path):
        home = tmp_path / "home"
        sessions = tmp_path / "sessions"
        sessions.mkdir()
        session_id = "11111111-2222-3333-4444-555555555555"
        write_rollout(
            sessions
            / f"rollout-2026-12-10T10-00-00-{session_id}.jsonl.zst",
            [
                rec(
                    "response_item",
                    {
                        "type": "function_call",
                        "name": "read_file",
                        "arguments": json.dumps({"path": "/tmp/x"}),
                    },
                )
            ],
        )

        codex_ingest.run_codex_ingest(sessions=sessions, home=home)
        events = read_events(home)

        assert len(events) == 1
        assert events[0].session_id == session_id
        assert (
            event_schema.events_dir(home) / f"codex-{session_id}.jsonl"
        ).exists()


class TestCursor:
    def make_session(self, sessions):
        return write_rollout(
            sessions / "rollout.jsonl.zst",
            [
                session_meta("session-cursor"),
                rec(
                    "response_item",
                    {
                        "type": "function_call",
                        "name": "shell",
                        "arguments": json.dumps({"cmd": "echo one"}),
                    },
                ),
                rec(
                    "response_item",
                    {
                        "type": "function_call",
                        "name": "web_search",
                        "arguments": json.dumps({"query": "two"}),
                    },
                ),
            ],
        )

    def test_second_run_is_a_no_op_and_fresh_is_deterministic(self, tmp_path):
        home = tmp_path / "home"
        sessions = tmp_path / "sessions"
        sessions.mkdir()
        self.make_session(sessions)

        first = codex_ingest.run_codex_ingest(sessions=sessions, home=home)
        assert first.files_ingested == 1
        assert first.events_written == 2

        second = codex_ingest.run_codex_ingest(sessions=sessions, home=home)
        assert second.files_ingested == 0
        assert second.files_skipped == 1
        assert second.events_written == 0

        fresh = codex_ingest.run_codex_ingest(
            sessions=sessions, home=home, fresh=True
        )
        assert fresh.files_ingested == 1
        assert fresh.events_written == 0
        assert fresh.events_existing == 2

        events = read_events(home)
        assert len(events) == 2
        assert len({event.event_id for event in events}) == 2

    def test_cursor_is_size_and_mtime_keyed(self, tmp_path):
        home = tmp_path / "home"
        sessions = tmp_path / "sessions"
        sessions.mkdir()
        path = self.make_session(sessions)

        codex_ingest.run_codex_ingest(sessions=sessions, home=home)
        cursor = codex_ingest.load_cursor(home)
        entry = cursor["files"][str(path.resolve())]

        stat = path.stat()
        assert entry["size"] == stat.st_size
        assert entry["mtime_ns"] == stat.st_mtime_ns


class TestRealCodexFiles:
    REAL_SESSIONS = Path.home() / ".codex" / "sessions"

    @pytest.mark.skipif(
        not REAL_SESSIONS.exists(),
        reason="real ~/.codex/sessions tree is unavailable",
    )
    def test_real_rollouts_decode_and_validate(self, tmp_path):
        home = tmp_path / "home"

        report = codex_ingest.run_codex_ingest(
            sessions=self.REAL_SESSIONS, home=home
        )

        assert report.files_seen > 0
        assert report.events_written > 0
        assert report.errors == []

        events = read_events(home)
        assert events
        assert all(event.agent_id == "codex" for event in events)
        assert all(event.session_id for event in events)
        assert all(
            event.action
            in {"RUN_COMMAND", "READ", "WRITE", "EDIT", "NETWORK", "TOOL"}
            for event in events
        )
        assert {"RUN_COMMAND", "NETWORK"}.issubset(
            {event.action for event in events}
        )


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
        timeout=120,
    )


class TestCodexIngestCli:
    def test_cli_one_pass_then_fresh(self, tmp_path):
        home = tmp_path / "home"
        sessions = tmp_path / "sessions"
        sessions.mkdir()
        write_rollout(
            sessions / "rollout.jsonl.zst",
            [
                session_meta("session-cli"),
                rec(
                    "response_item",
                    {
                        "type": "function_call",
                        "name": "shell",
                        "arguments": json.dumps({"cmd": "echo cli"}),
                    },
                ),
            ],
        )
        cwd = tmp_path / "elsewhere"
        cwd.mkdir()

        first = run_cli(
            ["ingest", "codex", "--sessions-dir", str(sessions), "--json"],
            home,
            cwd,
        )
        assert first.returncode == 0, first.stderr
        payload = json.loads(first.stdout)
        assert payload["events_written"] == 1

        fresh = run_cli(
            [
                "ingest",
                "codex",
                "--sessions-dir",
                str(sessions),
                "--fresh",
                "--json",
            ],
            home,
            cwd,
        )
        assert fresh.returncode == 0, fresh.stderr
        payload = json.loads(fresh.stdout)
        assert payload["events_written"] == 0
        assert payload["events_existing"] == 1
        assert len(read_events(home)) == 1
