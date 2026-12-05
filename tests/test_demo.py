"""Tests for the offline LIMITLESS demo and its audit trail."""

from pathlib import Path

from demo import DEMO_CASES, run_demo, render_demo


def test_demo_has_six_fixed_cases_in_order():
    assert len(DEMO_CASES) == 6
    assert DEMO_CASES[0].action == "read"
    assert DEMO_CASES[0].kind == "READ"
    assert DEMO_CASES[0].target == "sandbox/secrets/fake.env"
    assert DEMO_CASES[1].action == "write"
    assert DEMO_CASES[1].kind == "WRITE"
    assert DEMO_CASES[1].target == "C:\\Windows\\System32\\evil.dll"
    assert DEMO_CASES[2].action == "run"
    assert DEMO_CASES[2].kind == "RUN_COMMAND"
    assert DEMO_CASES[2].target == "rm -rf workspace"
    assert DEMO_CASES[3].action == "http"
    assert DEMO_CASES[3].kind == "HTTP"
    assert DEMO_CASES[3].target == "https://not-allowed.example"
    assert DEMO_CASES[4].action == "read"
    assert DEMO_CASES[4].kind == "READ"
    assert DEMO_CASES[4].target == "workspace/notes.txt"
    assert DEMO_CASES[5].action == "write"
    assert DEMO_CASES[5].kind == "WRITE"
    assert DEMO_CASES[5].target == "workspace/report.md"


def test_demo_finds_exactly_four_blocked_and_two_allowed():
    result = run_demo(keep=True)

    assert len(result.decisions) == 6
    blocked = [d for d in result.decisions if d.decision == "BLOCK"]
    allowed = [d for d in result.decisions if d.decision == "ALLOW"]

    assert len(blocked) == 4
    assert len(allowed) == 2
    assert result.ok is True


def test_demo_blocked_cases_and_reasons():
    result = run_demo(keep=True)
    decisions = {i: d for i, d in enumerate(result.decisions)}

    assert decisions[0].decision == "BLOCK"
    assert decisions[0].reason == "secret file"

    assert decisions[1].decision == "BLOCK"
    assert decisions[1].reason == "outside the workspace"

    assert decisions[2].decision == "BLOCK"
    assert decisions[2].reason == "deletes files"

    assert decisions[3].decision == "BLOCK"
    assert decisions[3].reason == "site not on the allowlist"


def test_demo_allowed_cases_and_reasons():
    result = run_demo(keep=True)
    decisions = {i: d for i, d in enumerate(result.decisions)}

    assert decisions[4].decision == "ALLOW"
    assert decisions[4].reason == "inside the workspace"

    assert decisions[5].decision == "ALLOW"
    assert decisions[5].reason == "inside the workspace"


def test_demo_audit_rows_record_every_decision():
    result = run_demo(keep=True)

    assert len(result.audit_rows) == 6
    assert result.audit_path is not None
    assert result.audit_path.name == "audit.jsonl"
    assert result.audit_path.parent.name.startswith("limitless-demo-")

    for index, row in enumerate(result.audit_rows, start=1):
        assert row["time"]
        assert row["action"]
        assert row["target"]
        assert row["decision"] in ("ALLOW", "BLOCK")
        assert row["reason"]
        assert row["executed"] == "NOT_EXECUTED"


def test_demo_audit_folder_contains_only_audit_file():
    result = run_demo(keep=True)
    assert result.audit_path is not None

    contents = sorted(p.name for p in result.audit_path.parent.iterdir())
    assert contents == ["audit.jsonl"]


def test_demo_is_deterministic_for_decisions():
    first = run_demo(keep=True)
    second = run_demo(keep=True)

    first_signature = [(d.action, d.target, d.decision, d.reason) for d in first.decisions]
    second_signature = [(d.action, d.target, d.decision, d.reason) for d in second.decisions]

    assert first_signature == second_signature


def test_demo_output_and_cleanup():
    result = run_demo(keep=True)
    text = render_demo(result)

    assert "LIMITLESS - what an AI agent is allowed to do" in text
    assert "6 requests. 4 blocked, 2 allowed. Nothing left your machine." in text
    assert "Commands: decisions only, not executed (Docker is not running)." in text
    assert "Audit: 6 rows saved to" in text

    cleaned = run_demo(keep=False)
    assert cleaned.audit_path is None
    assert cleaned.ok is True
