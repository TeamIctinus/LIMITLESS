"""Tests that default rule loading is anchored to the module, not the cwd."""

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import rules_engine  # noqa: E402


@pytest.fixture(autouse=True)
def reset_rules_cache():
    rules_engine._rules_cache = None
    rules_engine._rules_file_path = None
    yield
    rules_engine._rules_cache = None
    rules_engine._rules_file_path = None


def write_rules(path, rule_id="from-default"):
    path.write_text(
        json.dumps(
            {
                "version": "1.0",
                "rules": [
                    {
                        "id": rule_id,
                        "action": "READ",
                        "target_pattern": ".env",
                        "decision": "BLOCK",
                        "reason": "test",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )


def test_default_rules_file_is_anchored_to_module_directory():
    assert rules_engine.DEFAULT_RULES_FILE == PROJECT_ROOT / "project_rules.json"
    assert rules_engine.DEFAULT_RULES_FILE.is_absolute()


def test_load_rules_uses_default_from_any_working_directory(
    tmp_path, monkeypatch
):
    default = tmp_path / "project_rules.json"
    write_rules(default)
    monkeypatch.setattr(rules_engine, "DEFAULT_RULES_FILE", default)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    loaded = rules_engine.load_rules()

    assert set(loaded) == {"from-default"}
    assert loaded["from-default"].target_pattern == ".env"


def test_explicit_rules_path_still_wins(tmp_path, monkeypatch):
    default = tmp_path / "project_rules.json"
    explicit = tmp_path / "explicit.json"
    write_rules(default, rule_id="from-default")
    write_rules(explicit, rule_id="from-explicit")
    monkeypatch.setattr(rules_engine, "DEFAULT_RULES_FILE", default)

    loaded = rules_engine.load_rules(explicit)

    assert set(loaded) == {"from-explicit"}
