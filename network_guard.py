import json
import ssl
import socket
import certifi

from datetime import datetime, timezone
from urllib.parse import urlparse
from urllib.request import (
    Request,
    build_opener,
    HTTPSHandler,
    HTTPRedirectHandler,
)
from urllib.error import HTTPError, URLError


# ============================================================
# CONTROLLED NETWORK SECURITY
# ============================================================

ALLOWED_DOMAINS = {
    "example.com",
    "httpbin.org",
}

ALLOWED_METHODS = {
    "GET",
}

MAX_RESPONSE_SIZE = 64 * 1024  # 64 KB
REQUEST_TIMEOUT = 5

NETWORK_EVENT_LOG = "network_events.jsonl"


# ============================================================
# REDIRECT PROTECTION
# ============================================================

class NoRedirectHandler(HTTPRedirectHandler):
    """Prevent automatic redirects to unvalidated destinations."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# ============================================================
# HELPERS
# ============================================================

def utc_timestamp():
    return datetime.now(timezone.utc).isoformat()


def normalize_domain(domain):
    return domain.strip().lower().rstrip(".")


def validate_url(url):
    if not isinstance(url, str) or not url.strip():
        return False, "URL is required"

    try:
        parsed = urlparse(url.strip())

        if parsed.scheme.lower() != "https":
            return False, "Only HTTPS requests are allowed"

        if not parsed.hostname:
            return False, "URL must contain a hostname"

        # Reject URLs containing embedded credentials.
        if parsed.username is not None or parsed.password is not None:
            return False, "URLs containing credentials are not allowed"

        # Restrict requests to the standard HTTPS port.
        if parsed.port not in (None, 443):
            return False, "Only the standard HTTPS port is allowed"

        domain = normalize_domain(parsed.hostname)

    except (ValueError, AttributeError):
        return False, "Invalid URL"

    if domain not in ALLOWED_DOMAINS:
        return False, f"Domain not allowed: {domain}"

    return True, None


def validate_method(method):
    method = str(method or "").upper().strip()

    if method not in ALLOWED_METHODS:
        return False, f"HTTP method not allowed: {method}"

    return True, None


def log_network_event(event):
    entry = {
        "timestamp": utc_timestamp(),
        **event,
    }

    with open(NETWORK_EVENT_LOG, "a", encoding="utf-8") as file:
        file.write(json.dumps(entry) + "\n")


def blocked_result(url, method, reason, risk="HIGH"):
    result = {
        "success": False,
        "decision": "BLOCK",
        "risk": risk,
        "url": url,
        "method": method,
        "reason": reason,
    }

    log_network_event({
        "event_type": "NETWORK_REQUEST",
        "url": url,
        "method": method,
        "decision": "BLOCK",
        "execution_result": "NOT_EXECUTED",
        "reason": reason,
    })

    return result


# ============================================================
# NETWORK REQUEST
# ============================================================

def network_request(url, method="GET", headers=None):
    method = str(method or "").upper().strip()

    if headers is None:
        headers = {}

    # Do not accept malformed header collections.
    if not isinstance(headers, dict):
        return blocked_result(
            url,
            method,
            "Headers must be provided as a dictionary",
            risk="MEDIUM",
        )

    # --------------------------------------------------------
    # METHOD SECURITY
    # --------------------------------------------------------

    method_allowed, method_reason = validate_method(method)

    if not method_allowed:
        return blocked_result(
            url,
            method,
            method_reason,
            risk="MEDIUM",
        )

    # --------------------------------------------------------
    # URL SECURITY
    # --------------------------------------------------------

    url_allowed, url_reason = validate_url(url)

    if not url_allowed:
        return blocked_result(
            url,
            method,
            url_reason,
            risk="HIGH",
        )

    # --------------------------------------------------------
    # TLS CONFIGURATION
    # --------------------------------------------------------

    try:
        ssl_context = ssl.create_default_context(
            cafile=certifi.where()
        )

        opener = build_opener(
            NoRedirectHandler(),
            HTTPSHandler(context=ssl_context),
        )

    except Exception as error:
        reason = f"TLS configuration failed: {error}"

        log_network_event({
            "event_type": "NETWORK_REQUEST",
            "url": url,
            "method": method,
            "decision": "ALLOW",
            "execution_result": "ERROR",
            "reason": reason,
        })

        return {
            "success": False,
            "decision": "ALLOW",
            "risk": "MEDIUM",
            "url": url,
            "method": method,
            "reason": reason,
        }

    # --------------------------------------------------------
    # BUILD REQUEST
    # --------------------------------------------------------

    try:
        request = Request(
            url=url.strip(),
            method=method,
            headers=headers,
        )
    except Exception as error:
        return blocked_result(
            url,
            method,
            f"Invalid request: {error}",
            risk="MEDIUM",
        )

    # --------------------------------------------------------
    # EXECUTE REQUEST
    # --------------------------------------------------------

    try:
        with opener.open(
            request,
            timeout=REQUEST_TIMEOUT,
        ) as response:

            # Read at most 64 KB plus one byte to detect truncation.
            data = response.read(MAX_RESPONSE_SIZE + 1)

            truncated = len(data) > MAX_RESPONSE_SIZE

            if truncated:
                data = data[:MAX_RESPONSE_SIZE]

            body = data.decode("utf-8", errors="replace")

            result = {
                "success": True,
                "decision": "ALLOW",
                "risk": "LOW",
                "url": url,
                "method": method,
                "status_code": response.status,
                "content_type": response.headers.get("Content-Type"),
                "body": body,
                "truncated": truncated,
            }

            log_network_event({
                "event_type": "NETWORK_REQUEST",
                "url": url,
                "method": method,
                "decision": "ALLOW",
                "execution_result": "SUCCESS",
                "status_code": response.status,
                "truncated": truncated,
            })

            return result

    # --------------------------------------------------------
    # HTTP ERRORS AND REDIRECTS
    # --------------------------------------------------------

    except HTTPError as error:
        try:
            # Redirects are not followed. The destination is
            # never requested automatically.
            if 300 <= error.code < 400:
                return blocked_result(
                    url,
                    method,
                    (
                        f"Redirect blocked: HTTP {error.code}. "
                        "Redirect destinations are not followed."
                    ),
                    risk="HIGH",
                )

            # The request passed policy, but the server returned
            # an HTTP error response.
            result = {
                "success": False,
                "decision": "ALLOW",
                "risk": "LOW",
                "url": url,
                "method": method,
                "status_code": error.code,
                "reason": f"HTTP error: {error.code}",
            }

            log_network_event({
                "event_type": "NETWORK_REQUEST",
                "url": url,
                "method": method,
                "decision": "ALLOW",
                "execution_result": "HTTP_ERROR",
                "status_code": error.code,
            })

            return result

        finally:
            error.close()

    # --------------------------------------------------------
    # TIMEOUT
    # --------------------------------------------------------

    except (socket.timeout, TimeoutError):
        reason = "Network request timed out"

        log_network_event({
            "event_type": "NETWORK_REQUEST",
            "url": url,
            "method": method,
            "decision": "ALLOW",
            "execution_result": "TIMEOUT",
            "reason": reason,
        })

        return {
            "success": False,
            "decision": "ALLOW",
            "risk": "LOW",
            "url": url,
            "method": method,
            "reason": reason,
        }

    # --------------------------------------------------------
    # NETWORK ERRORS
    # --------------------------------------------------------

    except URLError as error:
        reason = str(error.reason)

        result = {
            "success": False,
            "decision": "ALLOW",
            "risk": "LOW",
            "url": url,
            "method": method,
            "reason": f"Network error: {reason}",
        }

        log_network_event({
            "event_type": "NETWORK_REQUEST",
            "url": url,
            "method": method,
            "decision": "ALLOW",
            "execution_result": "NETWORK_ERROR",
            "reason": reason,
        })

        return result

    # --------------------------------------------------------
    # UNEXPECTED ERRORS
    # --------------------------------------------------------

    except Exception as error:
        reason = f"Unexpected network error: {error}"

        log_network_event({
            "event_type": "NETWORK_REQUEST",
            "url": url,
            "method": method,
            "decision": "ALLOW",
            "execution_result": "ERROR",
            "reason": reason,
        })

        return {
            "success": False,
            "decision": "ALLOW",
            "risk": "MEDIUM",
            "url": url,
            "method": method,
            "reason": reason,
        }


# ============================================================
# DIRECT TESTS
# ============================================================

if __name__ == "__main__":
    print("=" * 60)
    print("CONTROLLED NETWORK SECURITY")
    print("=" * 60)

    tests = [
        (
            "TEST 1: ALLOWED DOMAIN",
            "https://example.com",
            "GET",
        ),
        (
            "TEST 2: BLOCKED DOMAIN",
            "https://google.com",
            "GET",
        ),
        (
            "TEST 3: HTTP REQUEST",
            "http://example.com",
            "GET",
        ),
        (
            "TEST 4: BLOCKED METHOD",
            "https://example.com",
            "POST",
        ),
        (
            "TEST 5: NON-STANDARD PORT",
            "https://example.com:8443",
            "GET",
        ),
    ]

    for title, test_url, test_method in tests:
        print(f"\n{title}")
        print("-" * 60)

        result = network_request(
            test_url,
            test_method,
        )

        # Avoid printing full response bodies in the test output.
        display_result = dict(result)
        if "body" in display_result:
            display_result["body"] = (
                f"<{len(display_result['body'])} characters omitted>"
            )

        print(json.dumps(display_result, indent=2))