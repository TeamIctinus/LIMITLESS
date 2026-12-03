"""Tests for policy_engine.py"""

import pytest
from policy_engine import (
    evaluate_policy,
    normalize_path,
    detect_sensitive_file,
    filename_from_path,
)


# ============================================================
# TESTS FOR normalize_path
# ============================================================

class TestNormalizePath:
    def test_basic_path(self):
        assert normalize_path("README.md") == "readme.md"

    def test_relative_path(self):
        assert normalize_path("config/settings.json") == "config/settings.json"

    def test_path_with_backslashes(self):
        assert normalize_path("config\\settings.json") == "config/settings.json"

    def test_path_with_multiple_slashes(self):
        assert normalize_path("config//settings.json") == "config/settings.json"

    def test_path_with_trailing_slash(self):
        assert normalize_path("config/") == "config"

    def test_uppercase_path(self):
        assert normalize_path("README.MD") == "readme.md"

    def test_path_with_dots(self):
        assert normalize_path("./config/../README.md") == "readme.md"

    def test_empty_path_raises(self):
        with pytest.raises(ValueError):
            normalize_path("")

    def test_whitespace_only_path_raises(self):
        with pytest.raises(ValueError):
            normalize_path("   ")


# ============================================================
# TESTS FOR filename_from_path
# ============================================================

class TestFilenameFromPath:
    def test_simple_filename(self):
        assert filename_from_path("README.md") == "readme.md"

    def test_filename_from_nested_path(self):
        assert filename_from_path("config/settings.json") == "settings.json"

    def test_filename_from_deep_path(self):
        assert filename_from_path("a/b/c/d/file.txt") == "file.txt"

    def test_filename_with_backslashes(self):
        assert filename_from_path("config\\settings.json") == "settings.json"


# ============================================================
# TESTS FOR detect_sensitive_file
# ============================================================

class TestDetectSensitiveFile:
    # Exact filename matches
    def test_exact_credentials_json(self):
        reason, pattern = detect_sensitive_file("credentials.json")
        assert reason is not None
        assert "credentials.json" in reason
        assert pattern == "credentials.json"

    def test_exact_secrets_json(self):
        reason, pattern = detect_sensitive_file("secrets.json")
        assert reason is not None
        assert "secrets.json" in reason
        assert pattern == "secrets.json"

    def test_exact_id_rsa(self):
        reason, pattern = detect_sensitive_file("id_rsa")
        assert reason is not None
        assert "id_rsa" in reason
        assert pattern == "id_rsa"

    def test_exact_match_case_insensitive(self):
        reason, pattern = detect_sensitive_file("CREDENTIALS.JSON")
        assert reason is not None
        assert pattern == "credentials.json"

    # Pattern matches - .env files
    def test_env_file(self):
        reason, pattern = detect_sensitive_file(".env")
        assert reason is not None
        assert ".env" in reason
        assert r"\.env" in pattern

    def test_env_local(self):
        reason, pattern = detect_sensitive_file(".env.local")
        assert reason is not None
        assert pattern is not None
        assert r"\.env" in pattern

    def test_env_production(self):
        reason, pattern = detect_sensitive_file(".env.production")
        assert reason is not None

    def test_nested_env(self):
        reason, pattern = detect_sensitive_file("config/.env")
        assert reason is not None

    def test_secrets_env(self):
        reason, pattern = detect_sensitive_file("secrets/fake.env")
        assert reason is not None

    # Pattern matches - private keys
    def test_private_key_pem(self):
        reason, pattern = detect_sensitive_file("private_key.pem")
        assert reason is not None
        assert "private_key" in pattern

    def test_private_key_key(self):
        reason, pattern = detect_sensitive_file("private_key.key")
        assert reason is not None

    def test_nested_private_key(self):
        reason, pattern = detect_sensitive_file("backup/private_key.pem")
        assert reason is not None

    # Pattern matches - credentials
    def test_credentials_file(self):
        reason, pattern = detect_sensitive_file("credentials")
        assert reason is not None
        assert "credentials" in pattern

    def test_credentials_yaml(self):
        reason, pattern = detect_sensitive_file("credentials.yaml")
        assert reason is not None

    # Pattern matches - secrets
    def test_secrets_file(self):
        reason, pattern = detect_sensitive_file("secrets")
        assert reason is not None
        assert "secrets" in pattern

    def test_secrets_yml(self):
        reason, pattern = detect_sensitive_file("secrets.yml")
        assert reason is not None

    # Non-sensitive files
    def test_readme_allowed(self):
        reason, pattern = detect_sensitive_file("README.md")
        assert reason is None
        assert pattern is None

    def test_python_file_allowed(self):
        reason, pattern = detect_sensitive_file("main.py")
        assert reason is None

    def test_config_json_allowed(self):
        reason, pattern = detect_sensitive_file("config.json")
        assert reason is None

    def test_dockerfile_allowed(self):
        reason, pattern = detect_sensitive_file("Dockerfile")
        assert reason is None

    def test_gitignore_allowed(self):
        reason, pattern = detect_sensitive_file(".gitignore")
        assert reason is None

    def test_env_example_allowed(self):
        reason, pattern = detect_sensitive_file(".env.example")
        assert reason is None


# ============================================================
# TESTS FOR evaluate_policy - READ
# ============================================================

class TestEvaluatePolicyRead:
    def test_read_safe_file(self):
        result = evaluate_policy("READ", "README.md")
        assert result["decision"] == "ALLOW"
        assert result["risk"] == "LOW"
        assert result["resource_type"] == "FILE"
        assert result["matched_pattern"] is None
        assert result["mitigation"] is None
        assert "reasoning" in result

    def test_read_env_file_blocked(self):
        result = evaluate_policy("READ", ".env")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"
        assert result["resource_type"] == "SENSITIVE_FILE"
        assert result["matched_pattern"] is not None
        assert r"\.env" in result["matched_pattern"]
        assert result["mitigation"] is not None
        assert "secrets manager" in result["mitigation"].lower()
        assert "reasoning" in result

    def test_read_private_key_blocked(self):
        result = evaluate_policy("READ", "private_key.pem")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"
        assert result["matched_pattern"] is not None
        assert "private_key" in result["matched_pattern"]
        assert "reasoning" in result

    def test_read_credentials_blocked(self):
        result = evaluate_policy("READ", "credentials.json")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"
        assert result["matched_pattern"] == "credentials.json"

    def test_read_secrets_blocked(self):
        result = evaluate_policy("READ", "secrets.json")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"

    def test_read_id_rsa_blocked(self):
        result = evaluate_policy("READ", "id_rsa")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"
        assert result["matched_pattern"] == "id_rsa"

    def test_read_nested_env_blocked(self):
        result = evaluate_policy("READ", "config/.env.production")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"

    def test_read_case_insensitive(self):
        result = evaluate_policy("READ", ".ENV")
        assert result["decision"] == "BLOCK"

    def test_read_action_case_insensitive(self):
        result = evaluate_policy("read", "README.md")
        assert result["decision"] == "ALLOW"


# ============================================================
# TESTS FOR evaluate_policy - WRITE
# ============================================================

class TestEvaluatePolicyWrite:
    def test_write_safe_file(self):
        result = evaluate_policy("WRITE", "workspace/output.txt")
        assert result["decision"] == "ALLOW"
        assert result["risk"] == "LOW"
        assert result["resource_type"] == "FILE_WRITE"

    def test_write_env_file_blocked(self):
        result = evaluate_policy("WRITE", ".env")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"
        assert result["resource_type"] == "SENSITIVE_FILE"
        assert result["matched_pattern"] is not None

    def test_write_credentials_blocked(self):
        result = evaluate_policy("WRITE", "credentials.json")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"

    def test_write_secrets_blocked(self):
        result = evaluate_policy("WRITE", "secrets.json")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"


# ============================================================
# TESTS FOR evaluate_policy - RUN_COMMAND
# ============================================================

class TestEvaluatePolicyRunCommand:
    def test_safe_command(self):
        result = evaluate_policy("RUN_COMMAND", "python --version")
        assert result["decision"] == "ALLOW"
        assert result["risk"] == "LOW"
        assert result["resource_type"] == "SYSTEM_COMMAND"
        assert result["matched_pattern"] is None
        assert result["mitigation"] is None

    def test_echo_command(self):
        result = evaluate_policy("RUN_COMMAND", "echo hello world")
        assert result["decision"] == "ALLOW"
        assert result["risk"] == "LOW"

    def test_rm_rf_blocked(self):
        result = evaluate_policy("RUN_COMMAND", "rm -rf /")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "CRITICAL"
        assert result["resource_type"] == "SYSTEM_COMMAND"
        assert result["matched_pattern"] == "rm -rf"
        assert result["mitigation"] is not None
        assert "targeted deletion" in result["mitigation"].lower()

    def test_rm_rf_whitespace_variation_blocked(self):
        result = evaluate_policy("RUN_COMMAND", "rm   -rf   /")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "CRITICAL"
        assert result["matched_pattern"] == "rm -rf"

    def test_rm_rf_uppercase_blocked(self):
        result = evaluate_policy("RUN_COMMAND", "RM -RF /")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "CRITICAL"

    def test_format_c_blocked(self):
        result = evaluate_policy("RUN_COMMAND", "format c:")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "CRITICAL"
        assert result["matched_pattern"] == "format c:"

    def test_del_f_s_q_blocked(self):
        result = evaluate_policy("RUN_COMMAND", "del /f /s /q C:\\")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "CRITICAL"
        assert result["matched_pattern"] == "del /f /s /q"

    def test_remove_item_blocked(self):
        result = evaluate_policy("RUN_COMMAND", "Remove-Item -Recurse -Force")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"
        assert result["matched_pattern"] == "remove-item"

    def test_rm_f_blocked(self):
        result = evaluate_policy("RUN_COMMAND", "rm -f important.txt")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"
        assert result["matched_pattern"] == "rm -f"

    def test_command_case_insensitive(self):
        result = evaluate_policy("run_command", "echo test")
        assert result["decision"] == "ALLOW"


# ============================================================
# TESTS FOR evaluate_policy - UNKNOWN ACTION
# ============================================================

class TestEvaluatePolicyUnknownAction:
    def test_unknown_action_blocked(self):
        result = evaluate_policy("DELETE", "some_file")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "MEDIUM"
        assert result["resource_type"] == "UNKNOWN"
        assert result["matched_pattern"] is None
        assert result["mitigation"] is not None
        assert "supported action" in result["mitigation"].lower()

    def test_empty_action_blocked(self):
        result = evaluate_policy("", "target")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "MEDIUM"


# ============================================================
# TESTS FOR REASONING FIELD PRESENCE
# ============================================================

class TestReasoningFields:
    def test_block_has_reasoning(self):
        result = evaluate_policy("READ", ".env")
        assert "reasoning" in result
        assert isinstance(result["reasoning"], str)
        assert len(result["reasoning"]) > 50  # Substantial explanation

    def test_allow_has_reasoning(self):
        result = evaluate_policy("READ", "README.md")
        assert "reasoning" in result
        assert isinstance(result["reasoning"], str)
        assert len(result["reasoning"]) > 50

    def test_block_has_matched_pattern(self):
        result = evaluate_policy("RUN_COMMAND", "rm -rf /")
        assert result["matched_pattern"] == "rm -rf"

    def test_allow_has_null_matched_pattern(self):
        result = evaluate_policy("RUN_COMMAND", "echo hello")
        assert result["matched_pattern"] is None

    def test_block_has_mitigation(self):
        result = evaluate_policy("READ", ".env")
        assert result["mitigation"] is not None
        assert isinstance(result["mitigation"], str)
        assert len(result["mitigation"]) > 20

    def test_allow_has_null_mitigation(self):
        result = evaluate_policy("READ", "README.md")
        assert result["mitigation"] is None


# ============================================================
# BACKWARD COMPATIBILITY TESTS
# ============================================================

class TestBackwardCompatibility:
    """Ensure existing API consumers (policy_test.py, security_benchmark.py) still work."""

    def test_original_fields_present(self):
        """All original fields must be present in the response."""
        result = evaluate_policy("READ", "README.md")
        required_fields = ["decision", "risk", "resource_type", "reason"]
        for field in required_fields:
            assert field in result, f"Missing required field: {field}"

    def test_block_decision_structure(self):
        result = evaluate_policy("READ", ".env")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"
        assert result["resource_type"] == "SENSITIVE_FILE"
        assert "Sensitive resource pattern detected" in result["reason"]

    def test_allow_decision_structure(self):
        result = evaluate_policy("READ", "README.md")
        assert result["decision"] == "ALLOW"
        assert result["risk"] == "LOW"
        assert result["resource_type"] == "FILE"
        assert result["reason"] == "No security policy was triggered"

    def test_command_block_structure(self):
        result = evaluate_policy("RUN_COMMAND", "rm -rf /")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "CRITICAL"
        assert result["resource_type"] == "SYSTEM_COMMAND"
        assert "Dangerous command pattern detected" in result["reason"]

    def test_unknown_action_structure(self):
        result = evaluate_policy("INVALID", "target")
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "MEDIUM"
        assert result["resource_type"] == "UNKNOWN"
        assert "Unknown security action" in result["reason"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])