"""Tests for the rules engine and its dashboard REST endpoints."""

import json
import os
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# Importing dashboard_server starts no background work, but make sure the
# optional WebSocket bridge is disabled if an endpoint touches it.
os.environ.setdefault("LIMITLESS_DASHBOARD_WS", "0")

import dashboard_server  # noqa: E402
import rules_engine  # noqa: E402


@pytest.fixture
def rules_file(tmp_path, monkeypatch):
    """Point the dashboard API at a throwaway project_rules.json."""
    path = tmp_path / "project_rules.json"

    monkeypatch.setattr(dashboard_server, "RULES_FILE", path, raising=False)
    monkeypatch.setattr(rules_engine, "_rules_cache", None, raising=False)
    monkeypatch.setattr(rules_engine, "_rules_file_path", None, raising=False)

    return path


@pytest.fixture
def client(rules_file):
    dashboard_server.app.config.update(TESTING=True)
    return dashboard_server.app.test_client()


def make_payload(**overrides):
    payload = {
        "id": "block-env-reads",
        "action": "READ",
        "target_pattern": ".env",
        "decision": "BLOCK",
        "reason": "Environment files contain secrets",
        "risk": "CRITICAL",
        "project_directory": "/srv/acme",
        "agent_id": "claude-code",
        "task_keywords": ["deploy", "debug"],
    }
    payload.update(overrides)
    return payload


class TestRuleValidation:
    def test_required_fields(self):
        with pytest.raises(ValueError, match="id is required"):
            rules_engine.validate_rule_payload({"action": "READ"})

    def test_rejects_unknown_action(self):
        with pytest.raises(ValueError, match="action must be one of"):
            rules_engine.validate_rule_payload(make_payload(action="DELETE"))

    def test_rejects_unknown_decision(self):
        with pytest.raises(ValueError, match="decision must be ALLOW or BLOCK"):
            rules_engine.validate_rule_payload(make_payload(decision="MAYBE"))

    def test_normalises_action_decision_and_risk(self):
        rule = rules_engine.validate_rule_payload(
            make_payload(action="read", decision="allow", risk="medium")
        )
        assert rule.action == "READ"
        assert rule.decision == "ALLOW"
        assert rule.risk == "MEDIUM"

    def test_keywords_accept_comma_string(self):
        rule = rules_engine.validate_rule_payload(
            make_payload(task_keywords="refactor, rename")
        )
        assert rule.task_keywords == ["refactor", "rename"]

    def test_rule_id_from_path_is_authoritative(self):
        payload = make_payload()
        payload.pop("id")
        rule = rules_engine.validate_rule_payload(payload, rule_id="block-env-reads")
        assert rule.id == "block-env-reads"

    def test_payload_id_cannot_change_on_update(self):
        with pytest.raises(ValueError, match="id cannot be changed"):
            rules_engine.validate_rule_payload(
                make_payload(id="other-id"), rule_id="block-env-reads"
            )


class TestRulesApi:
    def test_list_is_empty_initially(self, client):
        response = client.get("/api/rules")
        assert response.status_code == 200
        assert response.get_json() == {"rules": [], "count": 0}

    def test_create_rule_persists_to_disk(self, client, rules_file):
        response = client.post("/api/rules", json=make_payload())
        assert response.status_code == 201
        created = response.get_json()["rule"]
        assert created["id"] == "block-env-reads"
        assert created["task_keywords"] == ["deploy", "debug"]

        assert rules_file.exists()
        saved = json.loads(rules_file.read_text(encoding="utf-8"))
        assert saved["version"] == "1.0"
        assert saved["rules"][0]["decision"] == "BLOCK"
        # The atomic writer must not leave temporary files behind.
        assert list(rules_file.parent.glob(".project_rules.json.*.tmp")) == []

        listed = client.get("/api/rules").get_json()
        assert listed["count"] == 1

    def test_create_rejects_missing_required_field(self, client):
        payload = make_payload()
        payload.pop("reason")

        response = client.post("/api/rules", json=payload)
        assert response.status_code == 400
        assert "reason is required" in response.get_json()["error"]

    def test_create_rejects_duplicate_id(self, client):
        assert client.post("/api/rules", json=make_payload()).status_code == 201

        response = client.post("/api/rules", json=make_payload())
        assert response.status_code == 409

    def test_update_rule(self, client, rules_file):
        client.post("/api/rules", json=make_payload())

        response = client.put(
            "/api/rules/block-env-reads",
            json=make_payload(
                decision="ALLOW",
                target_pattern=".env.example",
                reason="Example file is safe",
            ),
        )
        assert response.status_code == 200
        updated = response.get_json()["rule"]
        assert updated["decision"] == "ALLOW"
        assert updated["target_pattern"] == ".env.example"

        saved = json.loads(rules_file.read_text(encoding="utf-8"))
        assert saved["rules"][0]["reason"] == "Example file is safe"

    def test_update_missing_rule_returns_404(self, client):
        response = client.put("/api/rules/missing", json=make_payload(id="missing"))
        assert response.status_code == 404

    def test_delete_rule(self, client, rules_file):
        client.post("/api/rules", json=make_payload())

        response = client.delete("/api/rules/block-env-reads")
        assert response.status_code == 200
        assert response.get_json() == {"deleted": "block-env-reads"}
        assert client.get("/api/rules").get_json()["count"] == 0

        saved = json.loads(rules_file.read_text(encoding="utf-8"))
        assert saved["rules"] == []

    def test_delete_missing_rule_returns_404(self, client):
        assert client.delete("/api/rules/missing").status_code == 404

    def test_saved_rule_drives_decisions(self, client, monkeypatch):
        client.post("/api/rules", json=make_payload())

        monkeypatch.setattr(rules_engine, "DEFAULT_RULES_FILE", dashboard_server.RULES_FILE)
        monkeypatch.setattr(rules_engine, "_rules_cache", None, raising=False)
        monkeypatch.setattr(rules_engine, "_rules_file_path", None, raising=False)

        decision, risk, reason, pattern = rules_engine.decide_action(
            "READ",
            "/srv/acme/.env",
            project_dir="/srv/acme",
            agent_id="claude-code",
            task_context="deploy to staging",
        )

        assert decision == "BLOCK"
        assert risk == "CRITICAL"
        assert reason == "Environment files contain secrets"
        assert pattern == ".env"
