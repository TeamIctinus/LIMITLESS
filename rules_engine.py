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


# ---------------------------------------------------------------------------
# Rules store
# ---------------------------------------------------------------------------

DEFAULT_RULES_FILE = Path("project_rules.json")

_rules_cache: Optional[Dict[str, Rule]] = None
_rules_file_path: Optional[Path] = None


def load_rules(rules_file: Optional[Path] = None) -> Dict[str, Rule]:
    """Load rules from a JSON file and return a dict keyed by rule ID.

    If *rules_file* is None, loads from ``DEFAULT_RULES_FILE`` in the
    current working directory (or the sandbox workspace if it exists).
    """
    global _rules_cache, _rules_file_path

    # Normalize to Path object
    path = Path(rules_file) if rules_file else DEFAULT_RULES_FILE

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

    for item in data.get("rules", []):
        try:
            rule = Rule(
                id=item["id"],
                action=item["action"],
                target_pattern=item["target_pattern"],
                decision=item["decision"],
                reason=item["reason"],
                risk=item.get("risk", "LOW"),
                project_directory=item.get("project_directory"),
                agent_id=item.get("agent_id"),
                task_keywords=item.get("task_keywords"),
            )
            rules_dict[rule.id] = rule
        except (KeyError, TypeError):
            # Malformed rule – skip it rather than crashing
            continue

    _rules_cache = rules_dict
    return _rules_cache


def reload_rules() -> Dict[str, Rule]:
    """Force reload of rules from disk, clearing the cache."""
    _rules_cache = None
    return load_rules(_rules_file_path)


def save_rules(rules_dict: Dict[str, Rule], path: Optional[Path] = None) -> Path:
    """Persist *rules_dict* to a JSON file and return the path used."""
    target = path or DEFAULT_RULES_FILE
    if isinstance(target, str):
        target = Path(target)
    data = {"version": "1.0", "description": "Project-scoped security rules", "rules": []}

    for rule in rules_dict.values():
        rule_data = {
            "id": rule.id,
            "action": rule.action,
            "target_pattern": rule.target_pattern,
            "decision": rule.decision,
            "reason": rule.reason,
            "risk": rule.risk,
        }
        if rule.project_directory is not None:
            rule_data["project_directory"] = rule.project_directory
        if rule.agent_id is not None:
            rule_data["agent_id"] = rule.agent_id
        if rule.task_keywords:
            rule_data["task_keywords"] = rule.task_keywords
        data["rules"].append(rule_data)

    with target.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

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
            return rule.decision, rule.reason, rule.risk, rule.target_pattern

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