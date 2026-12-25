"""Opt-in enforcement gate shared by interactive agent producers.

The gate itself never executes anything.  It asks ``rules_engine`` for the
policy decision and then decides whether the *client* may proceed:

* ``audit`` (default) always allows; the decision is recorded, never enforced.
* ``enforce`` denies when the policy says ``BLOCK``.

Mode and failure handling live in ``<LIMITLESS_HOME>/config.json``; the
``LIMITLESS_MODE`` and ``LIMITLESS_FAIL_CLOSED`` environment variables override
the file for one process tree.  ``fail_closed`` (default ``true``) means a
policy error or unusable target denies in enforce mode instead of letting the
action through.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import event_schema
import rules_engine

CONFIG_FILENAME = "config.json"
DEFAULT_MODE = "audit"
MODES = frozenset({"audit", "enforce"})

# Policy/rules actions differ from the event action vocabulary.
_EVALUATION_ACTIONS = {"EDIT": "WRITE", "NETWORK": "HTTP_REQUEST"}


@dataclass(frozen=True)
class GateDecision:
    decision: str
    risk: str
    reason: Optional[str]
    matched_pattern: Optional[str]
    mode: str
    allowed: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "risk": self.risk,
            "reason": self.reason,
            "matched_pattern": self.matched_pattern,
            "mode": self.mode,
            "allowed": self.allowed,
        }


def config_path(
    home: Optional[os.PathLike[str] | str] = None,
) -> Path:
    return event_schema.limitless_home(home) / CONFIG_FILENAME


def _as_bool(value: Any, default: bool) -> bool:
    if isinstance(value, bool):
        return value

    text = str(value).strip().lower()

    if text in {"1", "true", "yes", "on"}:
        return True

    if text in {"0", "false", "no", "off"}:
        return False

    return default


def load_config(
    home: Optional[os.PathLike[str] | str] = None,
) -> dict[str, Any]:
    """Load the config, tolerating a missing, corrupt, or partial file."""

    config: dict[str, Any] = {"mode": DEFAULT_MODE, "fail_closed": True}
    path = config_path(home)

    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        payload = None

    if isinstance(payload, dict):
        config.update(payload)

    mode = str(config.get("mode") or DEFAULT_MODE).strip().lower()
    config["mode"] = mode if mode in MODES else DEFAULT_MODE
    config["fail_closed"] = _as_bool(config.get("fail_closed", True), True)

    env_mode = os.environ.get("LIMITLESS_MODE", "").strip().lower()

    if env_mode in MODES:
        config["mode"] = env_mode

    env_fail = os.environ.get("LIMITLESS_FAIL_CLOSED")

    if env_fail is not None:
        config["fail_closed"] = _as_bool(env_fail, config["fail_closed"])

    return config


def set_mode(
    mode: str,
    home: Optional[os.PathLike[str] | str] = None,
) -> Path:
    """Persist *mode* while preserving the rest of the config."""

    value = str(mode).strip().lower()

    if value not in MODES:
        raise ValueError("mode must be 'audit' or 'enforce'")

    config = load_config(home)
    config["mode"] = value
    path = config_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f"{path.name}.tmp")
    temp.write_text(
        json.dumps(config, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temp, path)
    return path


def _failure(config: dict[str, Any], reason: str) -> GateDecision:
    mode = config["mode"]
    allowed = not (mode == "enforce" and config["fail_closed"])
    return GateDecision(
        decision="BLOCK",
        risk="MEDIUM",
        reason=reason,
        matched_pattern=None,
        mode=mode,
        allowed=allowed,
    )


def gate(
    action: Optional[str],
    target: Optional[str],
    *,
    project_dir: Optional[str] = None,
    agent_id: Optional[str] = None,
    task_context: Optional[str] = None,
    home: Optional[os.PathLike[str] | str] = None,
) -> GateDecision:
    """Evaluate one action and return whether the client may proceed."""

    config = load_config(home)
    mode = config["mode"]
    normalized_action = str(action or "").strip().upper()
    normalized_action = _EVALUATION_ACTIONS.get(
        normalized_action, normalized_action
    )
    target_text = str(target or "").strip()

    if not normalized_action or not target_text:
        return _failure(config, "No evaluable action or target")

    try:
        decision, risk, reason, matched_pattern = rules_engine.decide_action(
            normalized_action,
            target_text,
            project_dir=project_dir,
            agent_id=agent_id,
            task_context=task_context,
        )
    except Exception as exc:  # noqa: BLE001 - a policy error must not crash
        return _failure(
            config,
            f"LIMITLESS policy evaluation failed: {type(exc).__name__}",
        )

    decision = str(decision or "BLOCK").upper()
    risk = str(risk or "LOW").upper()
    allowed = decision != "BLOCK"

    if mode == "audit":
        allowed = True

    return GateDecision(
        decision=decision,
        risk=risk,
        reason=str(reason) if reason else None,
        matched_pattern=str(matched_pattern) if matched_pattern else None,
        mode=mode,
        allowed=allowed,
    )
