"""LIMITLESS Project-Scoped Security Rules Engine.

Loads JSON/YAML rule files and applies them with scoping per:
- project_directory: path prefix the rule applies to
- agent_id: optional agent identifier
- task_context: optional task description keywords

Each rule can ALLOW or BLOCK specific action/target pairs, with a reason
and risk level. Rules are evaluated in order; the first matching rule wins.
If no project/agent/task rule matches, the default pattern-based policy
from policy_engine.py applies.
"""

import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from policy_engine import (
    evaluate_policy,
    detect_sensitive_file,
    normalize_path,
    filename_from_path,
)

# ---------------------------------------------------------------------------
# Rule data model
# ---------------------------------------------------------------------------

class Rule:
    """A single security rule with scoping and ALLOW/BLOCK decision."""

    def __init__(
        self,
        id: str,
        action: str,
        target_pattern: str,
        decision: str,
        reason: str,
        risk: str = "LOW",
        # Scoping fields
        project_directory: Optional[str] = None,
        agent_id: Optional[str] = None,
        task_keywords: Optional[List[str]] = None,
    ):
        self.id = id
        self.action = action.upper()
        self.target_pattern = target_pattern
        self.decision = decision.upper()
        self.reason = reason
        self.risk = risk
        self.project_directory = project_directory  # e.g. "/home/user/my-project" or None = all projects
        self.agent_id = agent_id  # e.g. "claude-code" or None = all agents
        self.task_keywords = task_keywords or []  # e.g. ["refactor", "rename"] or None = all tasks

    def matches(
        self,
        action: str,
        target: str,
        project_dir: Optional[str],
        agent_id: Optional[str],
        task_context: Optional[str],
    ) -> bool:
        """Return True if this rule applies to the given action/target/context."""

        # Action must match
        if self.action != action.upper():
            return False

        # Agent ID must match (or be unbound)
        if self.agent_id is not None and self.agent_id != agent_id:
            return False

        # Project directory scoping
        if self.project_directory is not None:
            # Rule applies only if project_dir starts with (or equals) the rule's project_directory
            if project_dir is None:
                return False
            # Normalize both paths for comparison
            norm_rule = normalize_path(self.project_directory)
            norm_project = normalize_path(project_dir)
            # The project_dir must start with the rule's project_directory prefix
            if not norm_project.startswith(norm_rule):
                return False

        # Task context keyword matching
        if self.task_keywords and task_context:
            task_lower = task_context.lower()
            if not any(kw.lower() in task_lower for kw in self.task_keywords):
                return False

        # Target pattern matching
        # Support exact filename and glob-like patterns
        norm_target = normalize_path(target)
        norm_pattern = normalize_path(self.target_pattern)

        # Exact match after normalization
        if norm_target == norm_pattern:
            return True

        # Check if target is inside a sensitive directory pattern
        # e.g., rule pattern "secrets/" blocks any target under that prefix
        if norm_pattern.endswith("/"):
            # It's a directory prefix
            prefix = norm_pattern.rstrip("/")
            if norm_target.startswith(prefix + "/") or norm_target == prefix:
                return True
        elif norm_pattern in norm_target:
            # Pattern is a substring of the target path
            return True

        return False

    def to_dict(self) -> Dict[str, Any]:
        """Return the JSON-serialisable representation of this rule."""
        rule_data: Dict[str, Any] = {
            "id": self.id,
            "action": self.action,
            "target_pattern": self.target_pattern,
            "decision": self.decision,
            "reason": self.reason,
            "risk": self.risk,
        }
        if self.project_directory is not None:
            rule_data["project_directory"] = self.project_directory
        if self.agent_id is not None:
            rule_data["agent_id"] = self.agent_id
        if self.task_keywords:
            rule_data["task_keywords"] = list(self.task_keywords)
        return rule_data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Rule":
        """Build a rule from decoded JSON.

        This is intentionally lenient so hand-edited rule files keep loading;
        new rules submitted through the API are validated by
        :func:`validate_rule_payload` first.
        """
        return cls(
            id=str(data["id"]),
            action=str(data["action"]),
            target_pattern=str(data["target_pattern"]),
            decision=str(data["decision"]),
            reason=str(data["reason"]),
            risk=str(data.get("risk") or "LOW"),
            project_directory=data.get("project_directory"),
            agent_id=data.get("agent_id"),
            task_keywords=normalize_task_keywords(data.get("task_keywords")),
        )


# ---------------------------------------------------------------------------
# Validation shared by the REST API and any programmatic callers
# ---------------------------------------------------------------------------

VALID_ACTIONS = frozenset(
    {
        "READ",
        "WRITE",
        "RUN_COMMAND",
        "HTTP_REQUEST",
        "TOOL_REQUEST",
        "ISOLATE_AGENT",
        "CONTAINER_PULL",
    }
)
VALID_DECISIONS = frozenset({"ALLOW", "BLOCK"})
VALID_RISKS = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})


def _required_text(payload: Dict[str, Any], field: str) -> str:
    value = payload.get(field)
    text = "" if value is None else str(value).strip()
    if not text:
        raise ValueError(f"{field} is required")
    return text


def _optional_text(payload: Dict[str, Any], field: str) -> Optional[str]:
    value = payload.get(field)
    text = "" if value is None else str(value).strip()
    return text or None


def normalize_task_keywords(value: Any) -> List[str]:
    """Normalise task keywords from a list or comma-separated string."""
    if value is None or value == "":
        return []

    if isinstance(value, str):
        parts = value.split(",")
    elif isinstance(value, (list, tuple)):
        parts = value
    else:
        raise ValueError(
            "task_keywords must be a list of strings or a comma-separated string"
        )

    keywords: List[str] = []
    for part in parts:
        text = str(part).strip()
        if text:
            keywords.append(text)
    return keywords


def validate_rule_payload(
    payload: Any,
    rule_id: Optional[str] = None,
) -> Rule:
    """Validate an API payload and return a :class:`Rule`.

    ``rule_id`` is supplied by ``PUT /api/rules/<id>`` so the path is
    authoritative and a body without an ``id`` is still valid.
    """
    if not isinstance(payload, dict):
        raise ValueError("rule payload must be a JSON object")

    body_id = _optional_text(payload, "id")
    if rule_id is not None:
        if body_id is not None and body_id != rule_id:
            raise ValueError("id cannot be changed")
        identifier = rule_id
    else:
        identifier = body_id

    if not identifier:
        raise ValueError("id is required")

    action = _required_text(payload, "action").upper()
    if action not in VALID_ACTIONS:
        raise ValueError(
            "action must be one of: " + ", ".join(sorted(VALID_ACTIONS))
        )

    target_pattern = _required_text(payload, "target_pattern")

    decision = _required_text(payload, "decision").upper()
    if decision not in VALID_DECISIONS:
        raise ValueError("decision must be ALLOW or BLOCK")

    reason = _required_text(payload, "reason")

    risk = (_optional_text(payload, "risk") or "LOW").upper()
    if risk not in VALID_RISKS:
        raise ValueError("risk must be one of: " + ", ".join(sorted(VALID_RISKS)))

    return Rule(
        id=identifier,
        action=action,
        target_pattern=target_pattern,
        decision=decision,
        reason=reason,
        risk=risk,
        project_directory=_optional_text(payload, "project_directory"),
        agent_id=_optional_text(payload, "agent_id"),
        task_keywords=normalize_task_keywords(payload.get("task_keywords")),
    )


# ---------------------------------------------------------------------------
# Rules store
# ---------------------------------------------------------------------------

# Anchor the default to the module directory, not the process working
# directory, so hooks and the CLI load the same rules regardless of where they
# are launched from.  Explicit rule-file paths are still honoured unchanged.
DEFAULT_RULES_FILE = Path(__file__).resolve().parent / "project_rules.json"

_rules_cache: Optional[Dict[str, Rule]] = None
_rules_file_path: Optional[Path] = None
_rules_lock = threading.RLock()


def load_rules(rules_file: Optional[Path] = None) -> Dict[str, Rule]:
    """Load rules from a JSON file and return a dict keyed by rule ID.

    If *rules_file* is None, loads from ``DEFAULT_RULES_FILE`` next to this
    module (the repository root), so the result does not depend on the current
    working directory.
    """
    global _rules_cache, _rules_file_path

    # Normalize to Path object
    path = Path(rules_file) if rules_file else DEFAULT_RULES_FILE

    with _rules_lock:
        if _rules_cache is not None and _rules_file_path == path:
            return _rules_cache

        _rules_file_path = path

        rules_dict: Dict[str, Rule] = {}
        if not path.exists():
            # No rules file yet – return empty dict; the default policy
            # from policy_engine.py will be used exclusively.
            _rules_cache = rules_dict
            return rules_dict

        try:
            with path.open("r", encoding="utf-8") as f:
                data = json.load(f)
        except (json.JSONDecodeError, OSError):
            # Corrupt file – start fresh
            _rules_cache = rules_dict
            return rules_dict

        if not isinstance(data, dict):
            _rules_cache = rules_dict
            return rules_dict

        for item in data.get("rules", []):
            try:
                rule = Rule.from_dict(item)
                rules_dict[rule.id] = rule
            except (KeyError, TypeError, ValueError):
                # Malformed rule – skip it rather than crashing
                continue

        _rules_cache = rules_dict
        return _rules_cache


def reload_rules() -> Dict[str, Rule]:
    """Force reload of rules from disk, clearing the cache."""
    with _rules_lock:
        global _rules_cache
        _rules_cache = None
        return load_rules(_rules_file_path)


def save_rules(rules_dict: Dict[str, Rule], path: Optional[Path] = None) -> Path:
    """Persist *rules_dict* to a JSON file and return the path used.

    The write is atomic: the document is written to a temporary file in the
    same directory and then replaced with :func:`os.replace`, so a reader
    never observes a partially written ``project_rules.json``.
    """
    target = Path(path) if path else DEFAULT_RULES_FILE
    target.parent.mkdir(parents=True, exist_ok=True)

    data: Dict[str, Any] = {
        "version": "1.0",
        "description": "Project-scoped security rules",
        "rules": [],
    }
    data["rules"] = [rule.to_dict() for rule in rules_dict.values()]

    with _rules_lock:
        descriptor, temp_name = tempfile.mkstemp(
            prefix=f".{target.name}.",
            suffix=".tmp",
            dir=str(target.parent),
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2, ensure_ascii=False)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, target)
        except BaseException:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise

        # Invalidate cache so next load picks up the new file
        global _rules_cache
        _rules_cache = None
        return target


# ---------------------------------------------------------------------------
# Rule evaluation: decide ALLOW/BLOCK respecting both custom rules
# and the default pattern-based policy
# ---------------------------------------------------------------------------

def decide_action(
    action: str,
    target: str,
    project_dir: Optional[str] = None,
    agent_id: Optional[str] = None,
    task_context: Optional[str] = None,
) -> Tuple[str, str, Optional[str], Optional[str]]:
    """Return (decision, risk, reason, matched_pattern).

    The function first checks custom project/agent/task rules.
    If no rule matches, it falls back to the default
    ``policy_engine.evaluate_policy()``.

    Returns
    -------
    decision : {"ALLOW", "BLOCK"}
    risk : str one of "LOW", "MEDIUM", "CRITICAL"
    reason : human-readable explanation (may be None)
    matched_pattern : pattern string that triggered the decision, or None
    """
    # ---- 1. Try custom rules first -----------------------------------------
    rules = load_rules()
    for rule in rules.values():
        if rule.matches(action, target, project_dir, agent_id, task_context):
            return rule.decision, rule.risk, rule.reason, rule.target_pattern

    # ---- 2. Fall back to default pattern-based policy ----------------------
    result = evaluate_policy(action, target)
    decision = str(result.get("decision") or "BLOCK").upper()
    risk = str(result.get("risk") or "LOW")
    reason = str(result.get("reason") or "")
    matched_pattern = str(result.get("matched_pattern") or "")

    return decision, risk, reason, matched_pattern


# ---------------------------------------------------------------------------
# Convenience helpers: allow/block for specific scenarios
# ---------------------------------------------------------------------------

def allow_target(
    target: str,
    project_dir: Optional[str] = None,
    agent_id: Optional[str] = None,
    task_context: Optional[str] = None,
) -> bool:
    """Return True if *target* is allowed for the given context."""
    decision, _, _, _ = decide_action(
        "READ" if __import__("os").path.isfile(target) or "__file__" in target else "READ",
        target,
        project_dir=project_dir,
        agent_id=agent_id,
        task_context=task_context,
    )
    # The above is a simplified placeholder; in production the action
    # determination would be more sophisticated. For now, delegate to
    # the lower-level function.
    from policy_engine import evaluate_policy
    result = evaluate_policy("READ", target)
    return result["decision"] == "ALLOW"


def block_target(
    target: str,
    project_dir: Optional[str] = None,
    agent_id: Optional[str] = None,
    task_context: Optional[str] = None,
) -> bool:
    """Return True if *target* is blocked for the given context."""
    from policy_engine import evaluate_policy
    result = evaluate_policy("READ", target)
    return result["decision"] == "BLOCK"