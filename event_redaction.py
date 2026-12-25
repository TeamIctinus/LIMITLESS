"""Sensitive-data redaction shared by agent-event producers.

This module is intentionally standalone (standard library only) so hooks,
ingesters, and the CLI can redact event details without importing the sandbox
runtime, Docker helpers, or the network guard.

The logic is the same one historically exposed as
``sandbox_runtime.redact_sensitive_data``; the runtime now re-exports it from
here so there is a single implementation.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

# Mapping keys whose values are always sensitive (passwords, tokens, keys).
_SENSITIVE_KEY_PATTERN = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|credential|authorization|auth[_-]?header|cookie|"
    r"session[_-]?key)",
    re.IGNORECASE,
)

# Value patterns that look like credentials even when the key is generic.
_SENSITIVE_VALUE_PATTERNS = (
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\b(api[_-]?key\s*[=:]\s*)[^\s,;\"']+"),
    re.compile(r"(?i)\b(password\s*[=:]\s*)[^\s,;\"']+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
)

# Keep the capture group for the "name: value" patterns so the label survives.
_CAPTURE_GROUP_PATTERNS = {0, 1, 2}


def redact_sensitive_data(value: Any) -> Any:
    """Return a copy of *value* with likely secrets replaced by ``[REDACTED]``.

    Works recursively over dicts, lists, tuples and strings.  Dictionary keys
    that look sensitive are redacted wholesale; string values are additionally
    scrubbed for common credential shapes (bearer tokens, API keys, passwords,
    AWS/GitHub token prefixes).  The original object is never mutated.
    """

    if isinstance(value, dict):
        redacted: dict[Any, Any] = {}
        for key, item in value.items():
            if isinstance(key, str) and _SENSITIVE_KEY_PATTERN.search(key):
                redacted[key] = REDACTED
            else:
                redacted[key] = redact_sensitive_data(item)
        return redacted

    if isinstance(value, list):
        return [redact_sensitive_data(item) for item in value]

    if isinstance(value, tuple):
        return tuple(redact_sensitive_data(item) for item in value)

    if isinstance(value, str):
        return _redact_string(value)

    return value


def redact_text(value: str) -> str:
    """Redact likely credentials embedded in a single string."""

    return _redact_string(value)


def _redact_string(value: str) -> str:
    redacted = value

    for index, pattern in enumerate(_SENSITIVE_VALUE_PATTERNS):
        if index in _CAPTURE_GROUP_PATTERNS and pattern.groups:
            redacted = pattern.sub(
                lambda match: f"{match.group(1)}{REDACTED}",
                redacted,
            )
        else:
            redacted = pattern.sub(REDACTED, redacted)

    return redacted
