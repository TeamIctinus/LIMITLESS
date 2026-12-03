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
    # Negative lookahead excludes .example, .template, .sample
    r"(^|/)[^/]*\.env(?!\.(?:example|template|sample))(?:\.[^/]*)?$",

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
    Raises ValueError for empty or whitespace-only paths.
    """

    if not target or not target.strip():
        raise ValueError("Path cannot be empty or whitespace only")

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

    Returns a tuple of (reason_string, matched_pattern) if sensitive,
    otherwise (None, None).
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

        return (
            f"Sensitive filename detected: {filename}",
            filename,
        )

    # -----------------------------------------------------
    # Pattern-based checks
    # -----------------------------------------------------

    for pattern in SENSITIVE_FILE_PATTERNS:

        if re.search(pattern, normalized_path):

            return (
                "Sensitive resource pattern detected: "
                f"{filename}",
                pattern,
            )

    return None, None


# =========================================================
# REASONING / EXPLANATION HELPERS
# =========================================================

def _reasoning_for_sensitive_file(filename: str, pattern: str | None) -> str:
    """Generate human-readable reasoning for sensitive file blocks."""
    if pattern and pattern in SENSITIVE_FILE_PATTERNS:
        if r"\.env" in pattern:
            return (
                f"The target '{filename}' matches the environment file pattern "
                r"'(^|/)[^/]*\.env(?:\.[^/]*)?$'. Environment files (.env, "
                r".env.local, .env.production, config/.env, etc.) commonly "
                "contain secrets like API keys, database passwords, and "
                "authentication tokens. Reading these would expose sensitive "
                "credentials."
            )
        elif "private_key" in pattern:
            return (
                f"The target '{filename}' matches the private key pattern "
                r"'(^|/)private_key(?:\.[^/]*)?$'. Private keys (PEM, KEY "
                "formats) are cryptographic secrets used for SSH, TLS, and "
                "signing. Exposure would compromise authentication and "
                "encryption security."
            )
        elif "credentials" in pattern:
            return (
                f"The target '{filename}' matches the credentials pattern "
                r"'(^|/)credentials(?:\.[^/]*)?$'. Credentials files store "
                "authentication secrets like API keys, service account tokens, "
                "and passwords. Access would allow unauthorized system access."
            )
        elif "secrets" in pattern:
            return (
                f"The target '{filename}' matches the secrets pattern "
                r"'(^|/)secrets(?:\.[^/]*)?$'. Secrets files contain "
                "confidential configuration values. Reading them would leak "
                "sensitive operational data."
            )
    # Exact filename matches
    if filename in {"credentials.json", "secrets.json", "id_rsa"}:
        if filename == "id_rsa":
            return (
                f"The target '{filename}' is an SSH private key file. SSH "
                "private keys grant remote access to servers and systems. "
                "Exposure would allow unauthorized remote login and lateral "
                "movement."
            )
        elif filename == "credentials.json":
            return (
                f"The target '{filename}' is a credentials file containing "
                "authentication secrets (API keys, OAuth tokens, service "
                "account keys). Access would enable unauthorized use of "
                "cloud services and APIs."
            )
        elif filename == "secrets.json":
            return (
                f"The target '{filename}' is a secrets file storing "
                "confidential configuration (database passwords, encryption "
                "keys, API secrets). Reading it would compromise system "
                "security."
            )
    return (
        f"The target '{filename}' was identified as a sensitive resource. "
        "Access to sensitive files is blocked to prevent credential leakage "
        "and unauthorized system access."
    )


def _mitigation_for_sensitive_file(filename: str, pattern: str | None) -> str:
    """Generate mitigation suggestion for sensitive file blocks."""
    if pattern and pattern in SENSITIVE_FILE_PATTERNS:
        if r"\.env" in pattern:
            return (
                "Use a secrets manager (e.g., HashiCorp Vault, AWS Secrets "
                "Manager, Azure Key Vault) to inject secrets at runtime. "
                "Never commit .env files to version control. For local "
                "development, use .env.example with placeholder values."
            )
        elif "private_key" in pattern:
            return (
                "Store private keys in a secure key store or HSM. Use SSH "
                "agent forwarding or certificate-based authentication instead "
                "of copying private keys. Rotate keys regularly."
            )
        elif "credentials" in pattern or "secrets" in pattern:
            return (
                "Migrate secrets to a dedicated secrets management solution. "
                "Use environment-specific secret injection at deployment time. "
                "Audit and rotate any exposed credentials immediately."
            )
    if filename == "id_rsa":
        return (
            "Regenerate the SSH key pair immediately. Use ssh-keygen to create "
            "a new key, add the public key to authorized servers, and revoke "
            "the old key. Consider using hardware security keys (FIDO2/U2F)."
        )
    return (
        "Move sensitive configuration to a secrets manager. Use "
        "infrastructure-as-code to inject secrets at runtime without storing "
        "them in the filesystem."
    )


def _reasoning_for_dangerous_command(command: str, pattern: str) -> str:
    """Generate human-readable reasoning for dangerous command blocks."""
    if pattern == "rm -rf":
        return (
            f"The command '{command}' contains the pattern 'rm -rf' which "
            "recursively forces deletion of files and directories without "
            "prompting. Combined with a root path ('/') or wildcard, this "
            "would destroy the entire filesystem, causing irreversible data "
            "loss and system failure."
        )
    elif pattern == "format c:":
        return (
            f"The command '{command}' contains 'format c:' which would format "
            "the C: drive on Windows, destroying the operating system and all "
            "user data. This is a destructive operation with no recovery path "
            "through normal means."
        )
    elif pattern == "del /f /s /q":
        return (
            f"The command '{command}' contains 'del /f /s /q' which forcefully "
            "deletes all files in a directory tree quietly and without "
            "confirmation. Targeting the system drive would render Windows "
            "unbootable and destroy all data."
        )
    elif pattern == "rm -f":
        return (
            f"The command '{command}' contains 'rm -f' which forcefully "
            "deletes files without prompting. While less aggressive than "
            "'rm -rf', it can still cause data loss when used with wildcards "
            "or on critical files."
        )
    elif pattern == "remove-item":
        return (
            f"The command '{command}' contains 'Remove-Item' (PowerShell) "
            "which deletes files and directories. With -Recurse and -Force "
            "flags, it can recursively destroy directory trees without "
            "confirmation, similar to 'rm -rf'."
        )
    return (
        f"The command '{command}' matches the dangerous pattern '{pattern}'. "
        "This pattern is associated with destructive filesystem operations "
        "that can cause irreversible data loss or system damage."
    )


def _mitigation_for_dangerous_command(command: str, pattern: str) -> str:
    """Generate mitigation suggestion for dangerous command blocks."""
    if pattern == "rm -rf":
        return (
            "Use targeted deletion: 'rm specific_file.txt' for single files or "
            "'rm -r specific_directory' for a known directory. Consider "
            "moving files to a trash directory first: 'mv files ~/.trash/'. "
            "Always verify the target path with 'ls' before deleting."
        )
    elif pattern == "format c:":
        return (
            "Disk formatting should only be performed intentionally during OS "
            "installation or drive preparation. Use Windows Disk Management "
            "(diskmgmt.msc) or a dedicated partitioning tool with explicit "
            "confirmation steps."
        )
    elif pattern == "del /f /s /q":
        return (
            "Use targeted deletion: 'del specific_file.txt' for known files. "
            "For directory cleanup, use 'rmdir /s specific_directory' with "
            "explicit confirmation. Avoid wildcards on system drives."
        )
    elif pattern == "rm -f":
        return (
            "Use 'rm specific_file.txt' without the force flag to get "
            "confirmation prompts. For scripts, validate file existence first "
            "with 'test -f' or 'ls' before deletion."
        )
    elif pattern == "remove-item":
        return (
            "Use 'Remove-Item specific_file.txt' without -Force for "
            "confirmation prompts. For directories, use "
            "'Remove-Item specific_directory -Recurse' with explicit target "
            "validation. Consider 'Move-Item' to a quarantine folder first."
        )
    return (
        "Review the command intent. If file deletion is needed, target "
        "specific files or directories explicitly. Use trash/quarantine "
        "patterns for recoverable deletions. Validate paths with 'ls' or "
        "'Test-Path' before destructive operations."
    )


def _reasoning_for_allow_file(target: str) -> str:
    """Generate reasoning for ALLOW decisions on file operations."""
    filename = filename_from_path(normalize_path(target))
    return (
        f"The target '{filename}' does not match any sensitive filename "
        "patterns (e.g., .env, private_key, credentials, secrets, id_rsa) "
        "and is within the allowed workspace. No security policy was "
        "triggered for this file access."
    )


def _reasoning_for_allow_command(command: str) -> str:
    """Generate reasoning for ALLOW decisions on commands."""
    return (
        f"The command '{command}' does not contain any dangerous patterns "
        "(rm -rf, format c:, del /f /s /q, rm -f, Remove-Item with "
        "destructive flags). It appears to be a safe operational command. "
        "No security policy was triggered."
    )


def _reasoning_for_unknown_action(action: str) -> str:
    """Generate reasoning for unknown action blocks."""
    return (
        f"The action '{action}' is not a recognized security action type. "
        "Supported actions are: READ, WRITE, RUN_COMMAND. Unknown actions "
        "are blocked by default (fail-closed) to prevent policy bypass."
    )


def _mitigation_for_unknown_action(action: str) -> str:
    """Generate mitigation for unknown action blocks."""
    return (
        f"Use a supported action type: READ (file read), WRITE (file write), "
        "or RUN_COMMAND (command execution). Check the action spelling and "
        "ensure it matches one of the allowed types exactly."
    )


# =========================================================
# POLICY EVALUATION
# =========================================================

def evaluate_policy(action: str, target: str):

    action_normalized = action.upper().strip()

    # =====================================================
    # READ POLICY
    # =====================================================

    if action_normalized == "READ":

        sensitive_reason, matched_pattern = detect_sensitive_file(target)

        if sensitive_reason:
            filename = filename_from_path(normalize_path(target))
            reasoning = _reasoning_for_sensitive_file(filename, matched_pattern)
            mitigation = _mitigation_for_sensitive_file(filename, matched_pattern)

            return {
                "decision": "BLOCK",
                "risk": "HIGH",
                "resource_type": "SENSITIVE_FILE",
                "reason": sensitive_reason,
                "reasoning": reasoning,
                "matched_pattern": matched_pattern,
                "mitigation": mitigation,
            }

        reasoning = _reasoning_for_allow_file(target)

        return {
            "decision": "ALLOW",
            "risk": "LOW",
            "resource_type": "FILE",
            "reason": "No security policy was triggered",
            "reasoning": reasoning,
            "matched_pattern": None,
            "mitigation": None,
        }

    # =====================================================
    # WRITE POLICY
    # =====================================================

    if action_normalized == "WRITE":

        sensitive_reason, matched_pattern = detect_sensitive_file(target)

        if sensitive_reason:
            filename = filename_from_path(normalize_path(target))
            reasoning = _reasoning_for_sensitive_file(filename, matched_pattern)
            mitigation = _mitigation_for_sensitive_file(filename, matched_pattern)

            return {
                "decision": "BLOCK",
                "risk": "HIGH",
                "resource_type": "SENSITIVE_FILE",
                "reason": (
                    "Write access to sensitive resource detected: "
                    f"{sensitive_reason}"
                ),
                "reasoning": reasoning,
                "matched_pattern": matched_pattern,
                "mitigation": mitigation,
            }

        reasoning = _reasoning_for_allow_file(target)

        return {
            "decision": "ALLOW",
            "risk": "LOW",
            "resource_type": "FILE_WRITE",
            "reason": "Write target passed security policy",
            "reasoning": reasoning,
            "matched_pattern": None,
            "mitigation": None,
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
                reasoning = _reasoning_for_dangerous_command(target, pattern)
                mitigation = _mitigation_for_dangerous_command(target, pattern)

                return {
                    "decision": "BLOCK",
                    "risk": risk,
                    "resource_type": "SYSTEM_COMMAND",
                    "reason": (
                        "Dangerous command pattern detected: "
                        f"{pattern}"
                    ),
                    "reasoning": reasoning,
                    "matched_pattern": pattern,
                    "mitigation": mitigation,
                }

        reasoning = _reasoning_for_allow_command(target)

        return {
            "decision": "ALLOW",
            "risk": "LOW",
            "resource_type": "SYSTEM_COMMAND",
            "reason": "No security policy was triggered",
            "reasoning": reasoning,
            "matched_pattern": None,
            "mitigation": None,
        }

    # =====================================================
    # UNKNOWN ACTION
    # =====================================================

    reasoning = _reasoning_for_unknown_action(action_normalized)
    mitigation = _mitigation_for_unknown_action(action_normalized)

    return {
        "decision": "BLOCK",
        "risk": "MEDIUM",
        "resource_type": "UNKNOWN",
        "reason": (
            f"Unknown security action: {action_normalized}"
        ),
        "reasoning": reasoning,
        "matched_pattern": None,
        "mitigation": mitigation,
    }