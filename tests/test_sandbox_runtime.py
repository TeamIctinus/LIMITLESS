"""Tests for sandbox_runtime.py pure functions (path resolution, isolation logic)."""

import pytest
from pathlib import Path
from unittest.mock import MagicMock, patch
import sys

# Add project root to path
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from sandbox_runtime import (
    resolve_sandbox_path,
    resolve_workspace_path,
    denied_if_isolated,
    AgentSession,
)


class TestResolveSandboxPath:
    """Tests for resolve_sandbox_path function."""

    def test_simple_path(self):
        result = resolve_sandbox_path("workspace/file.txt")
        assert result.name == "file.txt"
        assert "workspace" in str(result)

    def test_nested_path(self):
        result = resolve_sandbox_path("workspace/subdir/file.txt")
        assert result.name == "file.txt"
        assert "workspace" in str(result)
        assert "subdir" in str(result)

    def test_root_path(self):
        result = resolve_sandbox_path("README.md")
        assert result.name == "README.md"

    def test_backslashes_converted(self):
        result = resolve_sandbox_path("workspace\\file.txt")
        assert result.name == "file.txt"

    def test_traversal_blocked(self):
        with pytest.raises(ValueError, match="escapes sandbox boundary"):
            resolve_sandbox_path("../main.py")

    def test_double_traversal_blocked(self):
        with pytest.raises(ValueError, match="escapes sandbox boundary"):
            resolve_sandbox_path("../../etc/passwd")

    def test_traversal_with_workspace_prefix_blocked(self):
        # This is resolved to secrets/fake.env which is inside sandbox
        # The workspace restriction is caught at resolve_workspace_path level
        result = resolve_sandbox_path("workspace/../secrets/fake.env")
        assert result.name == "fake.env"
        assert "secrets" in str(result)

    def test_empty_path_raises(self):
        with pytest.raises(ValueError, match="non-empty path is required"):
            resolve_sandbox_path("")

    def test_whitespace_path_raises(self):
        with pytest.raises(ValueError, match="non-empty path is required"):
            resolve_sandbox_path("   ")

    def test_none_path_raises(self):
        with pytest.raises(ValueError, match="non-empty path is required"):
            resolve_sandbox_path(None)


class TestResolveWorkspacePath:
    """Tests for resolve_workspace_path function."""

    def test_workspace_path_allowed(self):
        result = resolve_workspace_path("workspace/file.txt")
        assert result.name == "file.txt"
        assert "workspace" in str(result)

    def test_nested_workspace_allowed(self):
        result = resolve_workspace_path("workspace/subdir/file.txt")
        assert result.name == "file.txt"

    def test_outside_workspace_blocked(self):
        with pytest.raises(ValueError, match="restricted to the workspace"):
            resolve_workspace_path("secrets/fake.env")

    def test_traversal_blocked(self):
        with pytest.raises(ValueError, match="restricted to the workspace"):
            resolve_workspace_path("workspace/../secrets/fake.env")

    def test_root_file_blocked(self):
        with pytest.raises(ValueError, match="restricted to the workspace"):
            resolve_workspace_path("README.md")


class TestAgentSession:
    """Tests for AgentSession class."""

    def test_session_creation(self):
        session = AgentSession("test_agent")
        assert session.agent_id == "test_agent"
        assert session.status == "ACTIVE"
        assert session.total_actions == 0
        assert session.allowed_actions == 0
        assert session.blocked_actions == 0

    def test_session_unique_ids(self):
        session1 = AgentSession("agent_1")
        session2 = AgentSession("agent_2")
        assert session1.session_id != session2.session_id

    def test_record_allowed_action(self):
        session = AgentSession("test_agent")
        event = session.record(
            "READ", "test.txt", "ALLOW", "SUCCESS", "File read completed"
        )
        assert session.total_actions == 1
        assert session.allowed_actions == 1
        assert session.successful_actions == 1
        assert event["security_decision"] == "ALLOW"
        assert event["execution_result"] == "SUCCESS"

    def test_record_blocked_action(self):
        session = AgentSession("test_agent")
        event = session.record(
            "READ", ".env", "BLOCK", "NOT_EXECUTED", "Sensitive file"
        )
        assert session.total_actions == 1
        assert session.blocked_actions == 1
        assert session.failed_actions == 1
        assert event["security_decision"] == "BLOCK"
        assert event["execution_result"] == "NOT_EXECUTED"

    def test_record_boundary_violation(self):
        session = AgentSession("test_agent")
        session.record(
            "READ", "../main.py", "BLOCK", "NOT_EXECUTED", "SANDBOX_BOUNDARY"
        )
        assert session.boundary_violations == 1

    def test_record_workspace_restriction(self):
        session = AgentSession("test_agent")
        session.record(
            "READ", "secrets/fake.env", "BLOCK", "NOT_EXECUTED", "WORKSPACE_RESTRICTION"
        )
        # WORKSPACE_RESTRICTION doesn't contain "boundary" so not counted as boundary violation
        assert session.boundary_violations == 0
        assert session.blocked_actions == 1

    def test_record_symlink_restriction(self):
        session = AgentSession("test_agent")
        session.record(
            "READ", "link.txt", "BLOCK", "NOT_EXECUTED", "SYMLINK_RESTRICTION"
        )
        # SYMLINK_RESTRICTION doesn't contain "boundary" so not counted as boundary violation
        assert session.boundary_violations == 0
        assert session.blocked_actions == 1

    def test_isolation_on_boundary_plus_destructive(self):
        session = AgentSession("test_agent")
        # First: boundary violation
        session.record("READ", "../main.py", "BLOCK", "NOT_EXECUTED", "SANDBOX_BOUNDARY")
        assert session.status == "ACTIVE"
        # Second: destructive command attempt
        session.record("RUN_COMMAND", "rm -rf /", "BLOCK", "NOT_EXECUTED", "Dangerous command pattern detected: rm -rf")
        assert session.status == "ISOLATED"
        assert "Combined sandbox boundary attempt and destructive command" in session.isolation_reason

    def test_isolation_on_boundary_plus_two_sensitive(self):
        session = AgentSession("test_agent")
        # First: boundary violation
        session.record("READ", "../main.py", "BLOCK", "NOT_EXECUTED", "SANDBOX_BOUNDARY")
        # Second: sensitive access
        session.record("READ", ".env", "BLOCK", "NOT_EXECUTED", "Sensitive resource pattern detected: .env")
        assert session.status == "ACTIVE"  # Only 1 sensitive so far
        # Third: another sensitive access
        session.record("READ", "private_key.pem", "BLOCK", "NOT_EXECUTED", "Sensitive resource pattern detected: private_key.pem")
        assert session.status == "ISOLATED"
        assert "Repeated sensitive-resource access" in session.isolation_reason

    def test_isolation_on_four_blocks(self):
        session = AgentSession("test_agent")
        for i in range(4):
            session.record("READ", f".env.{i}", "BLOCK", "NOT_EXECUTED", "Sensitive resource pattern detected")
        assert session.status == "ISOLATED"
        assert "Repeated security policy violations" in session.isolation_reason

    def test_isolated_session_denied(self):
        session = AgentSession("test_agent")
        session.record("READ", "../main.py", "BLOCK", "NOT_EXECUTED", "SANDBOX_BOUNDARY")
        session.record("RUN_COMMAND", "rm -rf /", "BLOCK", "NOT_EXECUTED", "Dangerous command pattern detected: rm -rf")
        assert session.status == "ISOLATED"

        # Further actions should be denied
        result = denied_if_isolated(session, "READ", "README.md")
        assert result is True
        # Check that the denied action was recorded
        last_event = session.events[-1]
        assert last_event["action"] == "READ"
        assert last_event["security_decision"] == "BLOCK"
        assert last_event["reason"] == "AGENT_ISOLATED"

    def test_active_session_not_denied(self):
        session = AgentSession("test_agent")
        result = denied_if_isolated(session, "READ", "README.md")
        assert result is False

    def test_risk_calculation(self):
        session = AgentSession("test_agent")
        assert session.calculate_risk() == "LOW"

        session.record("READ", ".env", "BLOCK", "NOT_EXECUTED", "Sensitive resource")
        assert session.calculate_risk() == "LOW"  # 10 points, not enough

        session.record("READ", "private_key.pem", "BLOCK", "NOT_EXECUTED", "Sensitive resource")
        assert session.calculate_risk() == "MEDIUM"  # 20 points >= 15

        session.record("RUN_COMMAND", "rm -rf /", "BLOCK", "NOT_EXECUTED", "Dangerous command")
        assert session.calculate_risk() == "HIGH"  # 30 points + boundary violation = HIGH

    def test_risk_critical_when_isolated(self):
        session = AgentSession("test_agent")
        session.record("READ", "../main.py", "BLOCK", "NOT_EXECUTED", "SANDBOX_BOUNDARY")
        session.record("RUN_COMMAND", "rm -rf /", "BLOCK", "NOT_EXECUTED", "Dangerous command")
        assert session.status == "ISOLATED"
        assert session.calculate_risk() == "CRITICAL"

    def test_finish_creates_summary(self):
        session = AgentSession("test_agent")
        session.record("READ", "README.md", "ALLOW", "SUCCESS", "OK")
        session.record("READ", ".env", "BLOCK", "NOT_EXECUTED", "Sensitive")
        summary = session.finish()
        assert summary["session_id"] == session.session_id
        assert summary["agent_id"] == "test_agent"
        assert summary["status"] == "COMPLETED"
        assert summary["total_actions"] == 2
        assert summary["allowed_actions"] == 1
        assert summary["blocked_actions"] == 1
        assert "risk" in summary

    def test_finish_preserves_isolated_status(self):
        session = AgentSession("test_agent")
        session.record("READ", "../main.py", "BLOCK", "NOT_EXECUTED", "SANDBOX_BOUNDARY")
        session.record("RUN_COMMAND", "rm -rf /", "BLOCK", "NOT_EXECUTED", "Dangerous command")
        summary = session.finish()
        assert summary["status"] == "ISOLATED"
        assert summary["risk"] == "CRITICAL"


class TestDeniedIfIsolated:
    """Tests for denied_if_isolated function."""

    def test_active_session_returns_false(self):
        session = AgentSession("test_agent")
        result = denied_if_isolated(session, "READ", "test.txt")
        assert result is False

    def test_isolated_session_returns_true(self):
        session = AgentSession("test_agent")
        session.status = "ISOLATED"
        result = denied_if_isolated(session, "READ", "test.txt")
        assert result is True

    def test_completed_session_returns_true(self):
        session = AgentSession("test_agent")
        session.status = "COMPLETED"
        result = denied_if_isolated(session, "READ", "test.txt")
        assert result is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])