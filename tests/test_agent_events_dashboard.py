"""Tests for dashboard ingestion of the agent event stream."""

import json
import os
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

os.environ.setdefault("LIMITLESS_DASHBOARD_WS", "0")

import dashboard_server  # noqa: E402
import event_schema  # noqa: E402


@pytest.fixture
def dashboard_logs(tmp_path, monkeypatch):
    """Point the dashboard at empty legacy logs and a throwaway agent dir."""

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


def write_event(directory, agent="agent-1", **overrides):
    event = event_schema.new_event(agent, **overrides)
    path = directory / f"{event_schema.safe_agent_filename(agent)}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(event.model_dump_json() + "\n")
    return event, path


class TestAgentEventLoading:
    def test_load_all_events_includes_agent_stream(self, dashboard_logs):
        event, _ = write_event(
            dashboard_logs,
            agent="agent-1",
            event_type="tool_call",
            action="READ",
            target=".env",
            decision="BLOCK",
            risk="HIGH",
        )

        records = dashboard_server._load_all_events()
        agent_records = [
            record
            for record in records
            if record.get("_stream") == "agent_events"
        ]

        assert len(agent_records) == 1
        assert agent_records[0]["event_id"] == event.event_id
        assert agent_records[0]["security_decision"] == "BLOCK"
        assert agent_records[0]["requested_target"] == ".env"

    def test_invalid_lines_are_skipped_and_counted(self, dashboard_logs):
        _, path = write_event(dashboard_logs)
        with path.open("a", encoding="utf-8") as handle:
            handle.write("{not json}\n")
            handle.write("[]\n")
            handle.write('{"agent_id": "missing-required-fields"}\n')

        records = dashboard_server._load_agent_events()
        stats = dashboard_server._agent_ingest_stats()

        assert len(records) == 1
        assert stats["invalid_lines"] == 3

    def test_partial_trailing_line_is_not_counted_invalid(
        self, dashboard_logs
    ):
        _, path = write_event(dashboard_logs)

        with path.open("a", encoding="utf-8") as handle:
            handle.write('{"event_id": "partial"')

        records = dashboard_server._load_agent_events()
        stats = dashboard_server._agent_ingest_stats()

        assert len(records) == 1
        assert stats["invalid_lines"] == 0

    def test_snapshot_includes_agent_events(self, dashboard_logs):
        event, _ = write_event(dashboard_logs)

        snapshot = dashboard_server._snapshot(limit=10)

        assert [item["event_id"] for item in snapshot["agent_events"]] == [
            event.event_id
        ]


class TestAgentEventTailer:
    def test_tail_position_keeps_partial_remainder(self, tmp_path):
        path = tmp_path / "agent.jsonl"
        path.write_bytes(b'{"complete": true}\n{"partial":')

        offset, remainder = dashboard_server._tail_position(path)

        assert offset == len(b'{"complete": true}\n')
        assert remainder == b'{"partial":'

    def test_tailer_finishes_line_started_before_startup(
        self, dashboard_logs
    ):
        hub = dashboard_server.EventHub()
        tailer = dashboard_server.AgentEventTailer(hub, dashboard_logs)
        subscriber = hub.subscribe()
        path = dashboard_logs / "started-agent.jsonl"
        event = event_schema.new_event("started-agent", action="READ")

        path.write_text(event.model_dump_json()[:-1], encoding="utf-8")
        tailer.start()
        tailer.stop()

        with path.open("a", encoding="utf-8") as handle:
            handle.write("}\n")

        tailer.poll()
        frame = subscriber.get_nowait()
        assert frame["event"]["event_id"] == event.event_id

    def test_tailer_buffers_partial_lines_and_counts_invalid(
        self, dashboard_logs
    ):
        hub = dashboard_server.EventHub()
        tailer = dashboard_server.AgentEventTailer(hub, dashboard_logs)
        subscriber = hub.subscribe()
        path = dashboard_logs / "live-agent.jsonl"
        event = event_schema.new_event("live-agent", action="READ")

        path.write_text(event.model_dump_json()[:-1], encoding="utf-8")
        tailer.poll()
        assert subscriber.empty()

        with path.open("a", encoding="utf-8") as handle:
            handle.write("}\n")

        tailer.poll()
        frame = subscriber.get_nowait()
        assert frame["stream"] == "agent_events"
        assert frame["event"]["event_id"] == event.event_id

        with path.open("a", encoding="utf-8") as handle:
            handle.write("not json\n")

        tailer.poll()
        assert tailer.invalid_lines == 1

    def test_tailer_reads_new_file_from_start(self, dashboard_logs):
        hub = dashboard_server.EventHub()
        tailer = dashboard_server.AgentEventTailer(hub, dashboard_logs)
        subscriber = hub.subscribe()

        event, _ = write_event(dashboard_logs, agent="new-agent")
        tailer.poll()

        frame = subscriber.get_nowait()
        assert frame["event"]["event_id"] == event.event_id


class TestAgentEventApi:
    @pytest.fixture
    def client(self, dashboard_logs):
        dashboard_server.app.config.update(TESTING=True)
        return dashboard_server.app.test_client()

    def test_events_api_returns_agent_stream(self, client, dashboard_logs):
        event, _ = write_event(dashboard_logs)

        response = client.get("/api/events")
        payload = response.get_json()

        assert response.status_code == 200
        assert payload["total"] == 1
        assert payload["events"][0]["_stream"] == "agent_events"
        assert payload["events"][0]["event_id"] == event.event_id

    def test_stats_include_agent_events(self, client, dashboard_logs):
        write_event(dashboard_logs, decision="BLOCK", risk="CRITICAL")

        payload = client.get("/api/stats").get_json()

        assert payload["events"] == 1
        assert payload["verdicts"]["BLOCK"] == 1
        assert payload["risks"]["CRITICAL"] == 1

    def test_health_reports_invalid_agent_lines(
        self, client, dashboard_logs
    ):
        _, path = write_event(dashboard_logs)
        with path.open("a", encoding="utf-8") as handle:
            handle.write("{broken}\n")

        payload = client.get("/health").get_json()

        assert payload["status"] == "ok"
        assert payload["agent_events"]["files"] == 1
        assert payload["agent_events"]["invalid_lines"] == 1
        assert "agent_tailer" in payload

    def test_csv_export_contains_agent_event(self, client, dashboard_logs):
        event, _ = write_event(
            dashboard_logs,
            agent="agent-1",
            action="READ",
            target=".env",
            decision="BLOCK",
            risk="HIGH",
        )

        body = client.get("/api/export.csv").get_data(as_text=True)

        assert "agent_events" in body
        assert event.event_id in body
        assert ".env" in body

    def test_jsonl_still_parses_legacy_logs(self, client, dashboard_logs):
        # A legacy-shaped record must keep working exactly as before.
        dashboard_server.EVENT_LOG.write_text(
            json.dumps(
                {
                    "timestamp": "2026-12-09T10:00:00+00:00",
                    "agent_id": "legacy",
                    "action": "READ",
                    "target": "README.md",
                    "security_decision": "ALLOW",
                }
            )
            + "\n",
            encoding="utf-8",
        )

        payload = client.get("/api/events").get_json()

        streams = {item["_stream"] for item in payload["events"]}
        assert streams == {"sandbox_events"}
