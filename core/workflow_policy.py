"""Safe workflow definition validation. No execution engine is provided."""
from __future__ import annotations

from typing import Any
_ALLOWED_TRIGGERS = {"finding_created", "finding_updated", "sla_due", "assessment_completed", "manual_review"}
_ALLOWED_ACTIONS = {"create_review_task", "notify_owner", "add_label", "generate_report"}


def validate_workflow(workflow: dict[str, Any]) -> dict[str, Any]:
    errors = []
    name = str(workflow.get("name", "")).strip()
    trigger = workflow.get("trigger")
    actions = workflow.get("actions")
    if not name: errors.append("name is required")
    if trigger not in _ALLOWED_TRIGGERS: errors.append("trigger is not allowed")
    if not isinstance(actions, list) or not actions: errors.append("actions must be a non-empty list")
    else:
        for i, action in enumerate(actions):
            if not isinstance(action, dict) or action.get("type") not in _ALLOWED_ACTIONS:
                errors.append(f"actions[{i}] is invalid or not permitted")
            elif action.get("type") == "notify_owner" and not action.get("message"):
                errors.append(f"actions[{i}] notify_owner requires a message")
    return {"valid": not errors, "errors": errors, "normalized": {"name": name, "trigger": trigger, "actions": actions if isinstance(actions, list) else []},
            "execution_enabled": False, "note": "Validation only; workflow actions are not executed."}
