"""Deterministic, non-executable previews for defensive response plans.

This module intentionally does not execute cloud, identity, network, or recovery
operations. It turns an explicitly requested allow-listed plan into a bounded
preview that a separate approval and execution service may later validate.
"""
from __future__ import annotations

from hashlib import sha256
import json
from typing import Any


ACTION_CATALOG: dict[str, dict[str, Any]] = {
    "collect_evidence": {
        "label": "Collect additional evidence",
        "mutating": False,
        "description": "Request additional authorized read-only evidence for operator review.",
    },
    "isolate_compute": {
        "label": "Isolate compute resource",
        "mutating": True,
        "description": "Proposed containment only; no network or cloud policy is changed.",
    },
    "revoke_session": {
        "label": "Revoke identity session",
        "mutating": True,
        "description": "Proposed session revocation only; no identity session is revoked.",
    },
    "rotate_credential": {
        "label": "Rotate exposed credential",
        "mutating": True,
        "description": "Proposed credential rotation only; no secret is read or changed.",
    },
    "failover_service": {
        "label": "Fail over service",
        "mutating": True,
        "description": "Proposed failover only; no service traffic or infrastructure is changed.",
    },
    "restore_backup": {
        "label": "Restore from verified backup",
        "mutating": True,
        "description": "Proposed restore only; no backup is mounted or restored.",
    },
}


def response_preview_digest(
    *, tenant_id: str, incident_id: str, requested_by: str,
    actions: list[dict[str, str]], evidence_refs: list[str] | None = None,
) -> str:
    """Recompute the canonical digest for an exact preview payload."""
    canonical = {
        "tenant_id": tenant_id,
        "incident_id": incident_id,
        "requested_by": requested_by,
        "actions": actions,
        "evidence_refs": sorted(set(evidence_refs or [])),
    }
    return sha256(
        json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()


class ResponsePreviewError(ValueError):
    """Raised when a response preview is malformed or outside the allow-list."""


def build_response_preview(
    *,
    tenant_id: str,
    incident_id: str,
    requested_by: str,
    actions: list[dict[str, str]],
    evidence_refs: list[str] | None = None,
) -> dict[str, Any]:
    """Build a tenant-bound preview. This function never executes an action."""
    for label, value, maximum in (
        ("tenant_id", tenant_id, 128),
        ("incident_id", incident_id, 128),
        ("requested_by", requested_by, 200),
    ):
        if not isinstance(value, str) or not value.strip() or len(value) > maximum:
            raise ResponsePreviewError(f"{label} must be a non-empty bounded string")

    if not isinstance(actions, list) or not 1 <= len(actions) <= 10:
        raise ResponsePreviewError("actions must contain between 1 and 10 entries")

    refs = evidence_refs or []
    if not isinstance(refs, list) or len(refs) > 100:
        raise ResponsePreviewError("evidence_refs must contain at most 100 entries")
    if any(not isinstance(ref, str) or not ref.strip() or len(ref) > 200 for ref in refs):
        raise ResponsePreviewError("each evidence reference must be a non-empty bounded string")

    normalized: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for item in actions:
        if not isinstance(item, dict):
            raise ResponsePreviewError("each action must be an object")
        action = item.get("action")
        target_id = item.get("target_id")
        reason = item.get("reason")
        if action not in ACTION_CATALOG:
            raise ResponsePreviewError("action is not in the defensive response allow-list")
        if not isinstance(target_id, str) or not target_id.strip() or len(target_id) > 200:
            raise ResponsePreviewError("each action requires an exact bounded target_id")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
            raise ResponsePreviewError("each action requires a bounded reason")
        key = (action, target_id)
        if key in seen:
            raise ResponsePreviewError("duplicate action/target pairs are not allowed")
        seen.add(key)
        normalized.append({"action": action, "target_id": target_id, "reason": reason})

    digest = response_preview_digest(
        tenant_id=tenant_id,
        incident_id=incident_id,
        requested_by=requested_by,
        actions=normalized,
        evidence_refs=refs,
    )

    steps = []
    for index, item in enumerate(normalized, start=1):
        catalog = ACTION_CATALOG[item["action"]]
        steps.append({
            "step": index,
            "action": item["action"],
            "label": catalog["label"],
            "target_id": item["target_id"],
            "reason": item["reason"],
            "description": catalog["description"],
            "read_only": not catalog["mutating"],
            "requires_human_approval": catalog["mutating"],
            "execution_enabled": False,
        })

    return {
        "status": "preview_only",
        "tenant_id": tenant_id,
        "incident_id": incident_id,
        "requested_by": requested_by,
        "action_digest": digest,
        "evidence_refs": canonical["evidence_refs"],
        "steps": steps,
        "execution_enabled": False,
        "production_mutations_enabled": False,
        "approval_notice": (
            "This preview is not an approval or an execution token. "
            "Every state-changing operation requires a separate, fresh, "
            "identity-verified approval and independent policy validation."
        ),
    }
