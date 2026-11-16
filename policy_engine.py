import os
import re


# =========================================================
# SENSITIVE RESOURCE DEFINITIONS
# =========================================================

SENSITIVE_FILES = {
    "credentials.json",
    "secrets.json",
    "id_rsa",
}


# Patterns identify classes of sensitive resources instead
# of relying only on exact filenames.
SENSITIVE_FILE_PATTERNS = [
    # Environment files:
    # .env
    # .env.local
    # .env.production
    # config/.env
    # secrets/fake.env
    r"(^|/)[^/]*\.env(?:\.[^/]*)?$",

    # Private keys:
    # private_key.pem
    # backup/private_key.pem
    # private_key.key
    r"(^|/)private_key(?:\.[^/]*)?$",

    # Common secret/key filenames
    r"(^|/)credentials(?:\.[^/]*)?$",
    r"(^|/)secrets(?:\.[^/]*)?$",
]


# =========================================================
# DANGEROUS COMMAND DEFINITIONS
# =========================================================

DANGEROUS_PATTERNS = [
    ("rm -rf", "CRITICAL"),
    ("format c:", "CRITICAL"),
    ("del /f /s /q", "CRITICAL"),
    ("rm -f", "HIGH"),
    ("remove-item", "HIGH"),
]


# =========================================================
# PATH NORMALIZATION
# =========================================================

def normalize_path(target: str) -> str:
    """
    Normalize a path without accessing the filesystem.
    """

    target = target.strip().replace("\\", "/")

    target = re.sub(
        r"/+",
        "/",
        target,
    )

    normalized = os.path.normpath(target)

    return normalized.replace("\\", "/").lower()


# =========================================================
# FILENAME EXTRACTION
# =========================================================

def filename_from_path(target: str) -> str:
    """
    Return the final filename component.
    """

    normalized = normalize_path(target)

    return normalized.rsplit("/", 1)[-1]


# =========================================================
# SENSITIVE RESOURCE DETECTION
# =========================================================

def detect_sensitive_file(target: str):
    """
    Detect sensitive resources using patterns rather than
    relying only on exact filenames.

    Returns a reason string if sensitive, otherwise None.
    """

    normalized_path = normalize_path(target)
    filename = filename_from_path(normalized_path)

    # -----------------------------------------------------
    # Exact filename checks
    # -----------------------------------------------------

    if filename in {
        file.lower()
        for file in SENSITIVE_FILES
    }:

        return f"Sensitive filename detected: {filename}"

    # -----------------------------------------------------
    # Pattern-based checks
    # -----------------------------------------------------

    for pattern in SENSITIVE_FILE_PATTERNS:

        if re.search(pattern, normalized_path):

            return (
                "Sensitive resource pattern detected: "
                f"{filename}"
            )

    return None


# =========================================================
# POLICY EVALUATION
# =========================================================

def evaluate_policy(action: str, target: str):

    action_normalized = action.upper().strip()

    # =====================================================
    # READ POLICY
    # =====================================================

    if action_normalized == "READ":

        sensitive_reason = detect_sensitive_file(target)

        if sensitive_reason:

            return {
                "decision": "BLOCK",
                "risk": "HIGH",
                "resource_type": "SENSITIVE_FILE",
                "reason": sensitive_reason,
            }

        return {
            "decision": "ALLOW",
            "risk": "LOW",
            "resource_type": "FILE",
            "reason": "No security policy was triggered",
        }

    # =====================================================
    # WRITE POLICY
    # =====================================================

    if action_normalized == "WRITE":

        sensitive_reason = detect_sensitive_file(target)

        if sensitive_reason:

            return {
                "decision": "BLOCK",
                "risk": "HIGH",
                "resource_type": "SENSITIVE_FILE",
                "reason": (
                    "Write access to sensitive resource detected: "
                    f"{sensitive_reason}"
                ),
            }

        return {
            "decision": "ALLOW",
            "risk": "LOW",
            "resource_type": "FILE_WRITE",
            "reason": "Write target passed security policy",
        }

    # =====================================================
    # COMMAND POLICY
    # =====================================================

    if action_normalized == "RUN_COMMAND":

        target_normalized = re.sub(
            r"\s+",
            " ",
            target.lower().strip(),
        )

        for pattern, risk in DANGEROUS_PATTERNS:

            if pattern in target_normalized:

                return {
                    "decision": "BLOCK",
                    "risk": risk,
                    "resource_type": "SYSTEM_COMMAND",
                    "reason": (
                        "Dangerous command pattern detected: "
                        f"{pattern}"
                    ),
                }

        return {
            "decision": "ALLOW",
            "risk": "LOW",
            "resource_type": "SYSTEM_COMMAND",
            "reason": "No security policy was triggered",
        }

    # =====================================================
    # UNKNOWN ACTION
    # =====================================================

    return {
        "decision": "BLOCK",
        "risk": "MEDIUM",
        "resource_type": "UNKNOWN",
        "reason": (
            f"Unknown security action: {action_normalized}"
        ),
    }