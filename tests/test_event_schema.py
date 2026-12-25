"""Tests for the standalone agent event schema and per-agent storage."""

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import event_schema  # noqa: E402


@pytest.fixture
def limit_home(tmp_path, monkeypatch):
    home = tmp_path / "limitless-home"
    monkeypatch.setenv("LIMITLESS_HOME", str(home))
    return home


class TestAgentEventSchema:
    def test_new_event_fills_id_and_timestamp(self):
        event = event_schema.new_event("agent-1")

        assert event.event_id
        assert event.timestamp.endswith("+00:00")
        assert event.schema_version == event_schema.SCHEMA_VERSION
        assert event.event_type == "event"

    def test_new_event_normalizes_core_fields(self):
        event = event_schema.new_event(
            " agent-1 ",
            " tool_call ",
            session_id=" session-1 ",
            action="read",
            target=" .env ",
            decision="block",
            risk="critical",
            reason=" secrets ",
            details={"resource_type": "file"},
        )

        assert event.agent_id == "agent-1"
        assert event.event_type == "tool_call"
        assert event.session_id == "session-1"
        assert event.action == "READ"
        assert event.target == ".env"
        assert event.decision == "BLOCK"
        assert event.risk == "CRITICAL"
        assert event.reason == "secrets"

    def test_parse_event_accepts_dict_json_and_line(self):
        payload = {
            "event_id": "evt-1",
            "timestamp": "2026-12-09T10:00:00Z",
            "agent_id": "agent-1",
            "event_type": "decision",
            "action": "READ",
            "decision": "ALLOW",
        }

        from_dict = event_schema.parse_event(payload)
        from_json = event_schema.parse_event(json.dumps(payload))
        from_line = event_schema.parse_event(json.dumps(payload) + "\n")

        assert from_dict == from_json == from_line
        assert from_dict.timestamp == "2026-12-09T10:00:00+00:00"

    def test_parse_event_rejects_missing_required_fields(self):
        with pytest.raises(ValueError):
            event_schema.parse_event({"agent_id": "agent-1"})

    def test_parse_event_rejects_bad_timestamp(self):
        with pytest.raises(ValueError, match="invalid timestamp"):
            event_schema.new_event("agent-1", timestamp="not-a-date")

    def test_agent_id_rejects_path_separators(self):
        with pytest.raises(ValueError, match="path separators"):
            event_schema.new_event("../escape")

        with pytest.raises(ValueError, match="path separators"):
            event_schema.new_event("team/agent")

    def test_details_must_be_object(self):
        with pytest.raises(ValueError, match="JSON object"):
            event_schema.new_event("agent-1", details=["not", "an", "object"])

    def test_enforced_defaults_false_and_round_trips(self, tmp_path):
        default_event = event_schema.new_event("agent-1")
        assert default_event.enforced is False

        event = event_schema.new_event("agent-1", enforced=True)
        assert event.enforced is True
        assert event_schema.parse_event(event.model_dump_json()).enforced is True

        path = event_schema.append_event(event, path=tmp_path / "events.jsonl")
        stored = event_schema.parse_event(
            path.read_text(encoding="utf-8").strip()
        )
        assert stored.enforced is True
        assert event_schema.to_dashboard_record(stored)["enforced"] is True

    def test_to_dashboard_record_maps_legacy_aliases(self):
        event = event_schema.new_event(
            "agent-1",
            "tool_call",
            session_id="session-1",
            action="read",
            target=".env",
            decision="block",
            risk="high",
            reason="sensitive",
            details={
                "resource_type": "file",
                "matched_pattern": "*.env",
            },
            tool="read_file",
        )

        record = event_schema.to_dashboard_record(event)

        assert record["event_id"] == event.event_id
        assert record["agent_id"] == "agent-1"
        assert record["session_id"] == "session-1"
        assert record["requested_target"] == ".env"
        assert record["security_decision"] == "BLOCK"
        assert record["decision"] == "BLOCK"
        assert record["risk"] == "HIGH"
        assert record["resource_type"] == "file"
        assert record["matched_pattern"] == "*.env"
        assert record["tool"] == "read_file"


class TestAgentEventStorage:
    def test_events_dir_defaults_under_limitless_home(self, limit_home):
        assert event_schema.limitless_home() == limit_home
        assert event_schema.events_dir() == limit_home / "events"

    def test_agent_log_path_is_sanitized(self, limit_home):
        path = event_schema.agent_log_path("team agent!")

        assert path == limit_home / "events" / "team_agent_.jsonl"

    def test_agent_log_path_rejects_traversal(self, limit_home):
        with pytest.raises(ValueError):
            event_schema.agent_log_path("../escape")

    def test_append_event_creates_per_agent_file(self, limit_home):
        first = event_schema.new_event("agent-1", action="READ", target="a.txt")
        second = event_schema.new_event("agent-1", action="WRITE", target="b.txt")

        path = event_schema.append_event(first)
        event_schema.append_event(second)

        assert path == limit_home / "events" / "agent-1.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2
        assert event_schema.parse_event(lines[0]) == first
        assert event_schema.parse_event(lines[1]) == second

    def test_append_event_separates_agents(self, limit_home):
        event_schema.append_event(event_schema.new_event("agent-a"))
        event_schema.append_event(event_schema.new_event("agent-b"))

        files = sorted(
            path.name
            for path in (limit_home / "events").glob("*.jsonl")
        )
        assert files == ["agent-a.jsonl", "agent-b.jsonl"]

    def test_append_event_accepts_dict(self, limit_home):
        payload = {
            "event_id": "evt-1",
            "timestamp": "2026-12-09T10:00:00+00:00",
            "agent_id": "agent-1",
            "event_type": "event",
        }

        path = event_schema.append_event(payload)

        assert event_schema.parse_event(
            path.read_text(encoding="utf-8").strip()
        ).event_id == "evt-1"

    def test_append_event_writes_newline_terminated_json(self, limit_home):
        event_schema.append_event(event_schema.new_event("agent-1"))
        raw = (limit_home / "events" / "agent-1.jsonl").read_bytes()

        assert raw.endswith(b"\n")
        assert raw.count(b"\n") == 1
        assert json.loads(raw.decode("utf-8"))["agent_id"] == "agent-1"
