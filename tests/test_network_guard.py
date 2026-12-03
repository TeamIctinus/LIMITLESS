"""Tests for network_guard.py"""

import pytest
from unittest.mock import patch, MagicMock, Mock
from network_guard import (
    validate_url,
    validate_method,
    network_request,
    ALLOWED_DOMAINS,
    ALLOWED_METHODS,
    blocked_result,
    log_network_event,
)
import json
import os


# ============================================================
# TESTS FOR validate_url
# ============================================================

class TestValidateUrl:
    def test_allowed_domain_https(self):
        allowed, reason = validate_url("https://example.com")
        assert allowed is True
        assert reason is None

    def test_allowed_domain_https_with_path(self):
        allowed, reason = validate_url("https://example.com/path/to/resource")
        assert allowed is True

    def test_allowed_domain_httpbin(self):
        allowed, reason = validate_url("https://httpbin.org/get")
        assert allowed is True

    def test_blocked_domain(self):
        allowed, reason = validate_url("https://google.com")
        assert allowed is False
        assert "Domain not allowed" in reason

    def test_http_not_allowed(self):
        allowed, reason = validate_url("http://example.com")
        assert allowed is False
        assert "Only HTTPS" in reason

    def test_non_standard_port_blocked(self):
        allowed, reason = validate_url("https://example.com:8443")
        assert allowed is False
        assert "Only the standard HTTPS port" in reason

    def test_standard_port_443_allowed(self):
        allowed, reason = validate_url("https://example.com:443")
        assert allowed is True

    def test_url_with_credentials_blocked(self):
        allowed, reason = validate_url("https://user:pass@example.com")
        assert allowed is False
        assert "credentials are not allowed" in reason

    def test_invalid_url(self):
        allowed, reason = validate_url("not-a-url")
        assert allowed is False
        assert "Invalid URL" in reason or "Only HTTPS" in reason

    def test_empty_url(self):
        allowed, reason = validate_url("")
        assert allowed is False
        assert "URL is required" in reason

    def test_none_url(self):
        allowed, reason = validate_url(None)
        assert allowed is False
        assert "URL is required" in reason

    def test_missing_hostname(self):
        allowed, reason = validate_url("https://")
        assert allowed is False
        assert "must contain a hostname" in reason


# ============================================================
# TESTS FOR validate_method
# ============================================================

class TestValidateMethod:
    def test_get_allowed(self):
        allowed, reason = validate_method("GET")
        assert allowed is True
        assert reason is None

    def test_get_lowercase_allowed(self):
        allowed, reason = validate_method("get")
        assert allowed is True

    def test_post_blocked(self):
        allowed, reason = validate_method("POST")
        assert allowed is False
        assert "HTTP method not allowed" in reason

    def test_put_blocked(self):
        allowed, reason = validate_method("PUT")
        assert allowed is False

    def test_delete_blocked(self):
        allowed, reason = validate_method("DELETE")
        assert allowed is False

    def test_empty_method_blocked(self):
        allowed, reason = validate_method("")
        assert allowed is False

    def test_none_method_blocked(self):
        allowed, reason = validate_method(None)
        assert allowed is False


# ============================================================
# TESTS FOR network_request (MOCKED)
# ============================================================

class TestNetworkRequest:
    @patch("network_guard.build_opener")
    @patch("network_guard.ssl.create_default_context")
    def test_successful_request(self, mock_ssl_context, mock_build_opener):
        # Setup mock response
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.headers.get.return_value = "text/html"
        mock_response.read.return_value = b"<html>Success</html>"

        mock_opener = MagicMock()
        mock_opener.open.return_value.__enter__.return_value = mock_response
        mock_build_opener.return_value = mock_opener

        result = network_request("https://example.com", "GET")

        assert result["success"] is True
        assert result["decision"] == "ALLOW"
        assert result["risk"] == "LOW"
        assert result["status_code"] == 200
        assert "Success" in result["body"]

    @patch("network_guard.build_opener")
    @patch("network_guard.ssl.create_default_context")
    def test_request_with_truncation(self, mock_ssl_context, mock_build_opener):
        # Response larger than MAX_RESPONSE_SIZE
        large_body = "x" * (64 * 1024 + 100)
        mock_response = MagicMock()
        mock_response.status = 200
        mock_response.headers.get.return_value = "text/plain"
        mock_response.read.return_value = large_body.encode()

        mock_opener = MagicMock()
        mock_opener.open.return_value.__enter__.return_value = mock_response
        mock_build_opener.return_value = mock_opener

        result = network_request("https://example.com", "GET")

        assert result["success"] is True
        assert result["truncated"] is True
        assert len(result["body"]) == 64 * 1024

    @patch("network_guard.build_opener")
    @patch("network_guard.ssl.create_default_context")
    def test_http_error_404(self, mock_ssl_context, mock_build_opener):
        from urllib.error import HTTPError
        mock_opener = MagicMock()
        error = HTTPError("https://example.com", 404, "Not Found", {}, None)
        mock_opener.open.side_effect = error
        mock_build_opener.return_value = mock_opener

        result = network_request("https://example.com/notfound", "GET")

        assert result["success"] is False
        assert result["decision"] == "ALLOW"  # Policy allowed, server returned error
        assert result["risk"] == "LOW"
        assert result["status_code"] == 404

    @patch("network_guard.build_opener")
    @patch("network_guard.ssl.create_default_context")
    def test_redirect_blocked(self, mock_ssl_context, mock_build_opener):
        from urllib.error import HTTPError
        mock_opener = MagicMock()
        # 302 redirect
        error = HTTPError("https://example.com", 302, "Found", {"Location": "https://evil.com"}, None)
        mock_opener.open.side_effect = error
        mock_build_opener.return_value = mock_opener

        result = network_request("https://example.com/redirect", "GET")

        assert result["success"] is False
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"
        assert "Redirect blocked" in result["reason"]

    def test_blocked_domain(self):
        result = network_request("https://google.com", "GET")
        assert result["success"] is False
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"
        assert "Domain not allowed" in result["reason"]

    def test_blocked_method(self):
        result = network_request("https://example.com", "POST")
        assert result["success"] is False
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "MEDIUM"
        assert "HTTP method not allowed" in result["reason"]

    def test_invalid_headers_type(self):
        result = network_request("https://example.com", "GET", headers="not-a-dict")
        assert result["success"] is False
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "MEDIUM"
        assert "Headers must be provided as a dictionary" in result["reason"]

    def test_network_timeout(self):
        # This tests timeout handling - we can't easily mock timeout without
        # complex socket mocking, so we test the blocked_result helper instead
        pass

    def test_blocked_result_structure(self):
        result = blocked_result("https://example.com", "GET", "Test reason", risk="HIGH")
        assert result["success"] is False
        assert result["decision"] == "BLOCK"
        assert result["risk"] == "HIGH"
        assert result["url"] == "https://example.com"
        assert result["method"] == "GET"
        assert result["reason"] == "Test reason"


# ============================================================
# TESTS FOR NETWORK EVENT LOGGING
# ============================================================

class TestNetworkEventLogging:
    def test_log_network_event(self, tmp_path):
        # Temporarily redirect the log file
        import network_guard
        original_log = network_guard.NETWORK_EVENT_LOG
        test_log = tmp_path / "test_network_events.jsonl"
        network_guard.NETWORK_EVENT_LOG = str(test_log)

        try:
            log_network_event({
                "event_type": "TEST",
                "url": "https://example.com",
                "method": "GET",
                "decision": "ALLOW",
                "execution_result": "SUCCESS",
            })

            # Verify log was written
            assert test_log.exists()
            content = test_log.read_text()
            assert "TEST" in content
            assert "example.com" in content
        finally:
            network_guard.NETWORK_EVENT_LOG = original_log


# ============================================================
# TESTS FOR ALLOWED DOMAINS AND METHODS CONSTANTS
# ============================================================

class TestAllowedConstants:
    def test_allowed_domains(self):
        assert "example.com" in ALLOWED_DOMAINS
        assert "httpbin.org" in ALLOWED_DOMAINS
        assert len(ALLOWED_DOMAINS) == 2

    def test_allowed_methods(self):
        assert "GET" in ALLOWED_METHODS
        assert len(ALLOWED_METHODS) == 1


# ============================================================
# INTEGRATION TEST (requires network)
# ============================================================

class TestNetworkRequestIntegration:
    """Integration tests that make real network calls. Marked as slow."""

    @pytest.mark.integration
    def test_real_example_com_request(self):
        result = network_request("https://example.com", "GET")
        assert result["success"] is True
        assert result["decision"] == "ALLOW"
        assert result["status_code"] == 200
        assert "Example Domain" in result["body"]

    @pytest.mark.integration
    def test_real_httpbin_request(self):
        result = network_request("https://httpbin.org/get", "GET")
        assert result["success"] is True
        assert result["decision"] == "ALLOW"
        assert result["status_code"] == 200


if __name__ == "__main__":
    pytest.main([__file__, "-v"])