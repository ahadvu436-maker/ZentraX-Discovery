"""Sandbox-only, approval-bound response execution primitives.

This module deliberately contains no cloud/identity provider implementation. A
caller must inject an explicitly sandbox-marked adapter. Production execution is
hard-disabled; this is a test/drill framework, not a production action service.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import threading
from typing import Any, Callable, Protocol

from asi_core.governance.response_preview import ACTION_CATALOG, response_preview_digest


class SandboxExecutionError(RuntimeError):
    """Raised when sandbox execution preconditions are not satisfied."""


class SandboxActionAdapter(Protocol):
    """Adapter contract implemented only by isolated test/sandbox backends."""

    is_sandbox: bool
    environment_id: str

    def snapshot(self, *, action: str, target_id: str) -> Any:
        raise NotImplementedError
    def apply(self, *, action: str, target_id: str, idempotency_key: str) -> Any:
        raise NotImplementedError
    def verify(self, *, action: str, target_id: str, applied: Any) -> bool:
        raise NotImplementedError
    def rollback(self, *, action: str, target_id: str, snapshot: Any) -> bool:
        raise NotImplementedError


@dataclass(frozen=True)
class SandboxExecutionRecord:
    execution_id: str
    tenant_id: str
    incident_id: str
    action_digest: str
    idempotency_key: str
    status: str
    environment_id: str
    completed_at: str


class SandboxResponseExecutor:
    """Execute approved response drills against an injected sandbox adapter.

    Idempotency records are process-local in this initial implementation. Do
    not use this class for production workloads or multiple worker processes.
    """

    def __init__(
        self,
        *,
        adapter: SandboxActionAdapter,
        grant_validator: Callable[[str, str, str], bool],
        production_enabled: bool = False,
    ) -> None:
        if production_enabled:
            raise SandboxExecutionError("production response execution is permanently disabled")
        if getattr(adapter, "is_sandbox", False) is not True:
            raise SandboxExecutionError("an explicitly sandbox-marked adapter is required")
        environment_id = getattr(adapter, "environment_id", None)
        if not isinstance(environment_id, str) or not environment_id.strip() or len(environment_id) > 128:
            raise SandboxExecutionError("a bounded sandbox environment identifier is required")
        if not callable(grant_validator):
            raise SandboxExecutionError("a fresh-grant validator is required")
        self._adapter = adapter
        self._grant_validator = grant_validator
        self._environment_id = environment_id
        self._records: dict[str, tuple[str, SandboxExecutionRecord]] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _approval_and_preview(
        *, tenant_id: str, approval: dict[str, Any], preview: dict[str, Any],
        requester_id: str, approver_id: str,
    ) -> tuple[str, list[dict[str, str]]]:
        if not all(isinstance(v, str) and v.strip() for v in (tenant_id, requester_id, approver_id)):
            raise SandboxExecutionError("tenant, requester, and approver identities are required")
        if requester_id == approver_id:
            raise SandboxExecutionError("the requester cannot approve their own response")
        if not isinstance(approval, dict) or approval.get("status") != "approved":
            raise SandboxExecutionError("a separately approved durable approval record is required")
        if approval.get("tenant_id") != tenant_id:
            raise SandboxExecutionError("approval tenant does not match the execution tenant")
        if approval.get("requested_by") != requester_id or approval.get("decided_by") != approver_id:
            raise SandboxExecutionError("approval identities do not match the execution actors")
        expires_at = approval.get("expires_at")
        if not isinstance(expires_at, str):
            raise SandboxExecutionError("approval expiry is missing")
        try:
            expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise SandboxExecutionError("approval expiry is invalid") from exc
        if expiry.tzinfo is None or expiry <= datetime.now(timezone.utc):
            raise SandboxExecutionError("approval is expired or has no timezone")

        if (
            not isinstance(preview, dict)
            or preview.get("status") != "preview_only"
            or preview.get("tenant_id") != tenant_id
            or preview.get("requested_by") != requester_id
            or preview.get("execution_enabled") is not False
            or preview.get("production_mutations_enabled") is not False
        ):
            raise SandboxExecutionError("a matching non-executable tenant-bound preview is required")
        steps = preview.get("steps")
        if not isinstance(steps, list) or not 1 <= len(steps) <= 10:
            raise SandboxExecutionError("preview steps are invalid")
        actions: list[dict[str, str]] = []
        for step in steps:
            if not isinstance(step, dict):
                raise SandboxExecutionError("preview step is invalid")
            action, target_id, reason = step.get("action"), step.get("target_id"), step.get("reason")
            if action not in ACTION_CATALOG or not all(isinstance(v, str) and v.strip() for v in (target_id, reason)):
                raise SandboxExecutionError("preview contains an unsupported action or target")
            if step.get("execution_enabled") is not False:
                raise SandboxExecutionError("preview step unexpectedly enables execution")
            actions.append({"action": action, "target_id": target_id, "reason": reason})

        digest = response_preview_digest(
            tenant_id=tenant_id,
            incident_id=str(preview.get("incident_id") or ""),
            requested_by=requester_id,
            actions=actions,
            evidence_refs=preview.get("evidence_refs", []),
        )
        if not isinstance(preview.get("action_digest"), str) or digest != preview["action_digest"]:
            raise SandboxExecutionError("preview digest does not match its canonical action payload")
        if approval.get("action_digest") != digest or approval.get("incident_id") != preview.get("incident_id"):
            raise SandboxExecutionError("approval is not bound to this exact preview")
        if approval.get("preview") is not None and approval["preview"] != preview:
            raise SandboxExecutionError("durable approval preview differs from the supplied preview")
        return digest, actions

    def execute(
        self,
        *,
        tenant_id: str,
        approval: dict[str, Any],
        preview: dict[str, Any],
        requester_id: str,
        approver_id: str,
        authorization_reference: str,
        idempotency_key: str,
    ) -> SandboxExecutionRecord:
        if not isinstance(authorization_reference, str) or not authorization_reference.strip() or len(authorization_reference) > 500:
            raise SandboxExecutionError("a fresh authorization reference is required")
        if not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key) > 128:
            raise SandboxExecutionError("a bounded idempotency key is required")

        digest, actions = self._approval_and_preview(
            tenant_id=tenant_id, approval=approval, preview=preview,
            requester_id=requester_id, approver_id=approver_id,
        )
        if not self._grant_validator(tenant_id, self._environment_id, authorization_reference):
            raise SandboxExecutionError("fresh sandbox authorization grant is invalid")

        with self._lock:
            prior = self._records.get(idempotency_key)
            if prior:
                prior_digest, record = prior
                if prior_digest != digest:
                    raise SandboxExecutionError("idempotency key was already used for a different action digest")
                return record

            completed: list[tuple[str, str, Any]] = []
            status = "succeeded"
            for item in actions:
                action, target_id = item["action"], item["target_id"]
                snapshot = self._adapter.snapshot(action=action, target_id=target_id)
                try:
                    applied = self._adapter.apply(
                        action=action, target_id=target_id,
                        idempotency_key=sha256(f"{idempotency_key}:{len(completed)}".encode()).hexdigest(),
                    )
                    if self._adapter.verify(action=action, target_id=target_id, applied=applied) is not True:
                        raise SandboxExecutionError("post-action verification failed")
                    completed.append((action, target_id, snapshot))
                except Exception as exc:
                    rollback_ok = self._adapter.rollback(
                        action=action, target_id=target_id, snapshot=snapshot,
                    )
                    for done_action, done_target, done_snapshot in reversed(completed):
                        rollback_ok = self._adapter.rollback(
                            action=done_action, target_id=done_target, snapshot=done_snapshot,
                        ) and rollback_ok
                    status = "rolled_back" if rollback_ok else "rollback_failed"
                    raise SandboxExecutionError(
                        f"sandbox action failed; rollback status: {status}"
                    ) from exc

            record = SandboxExecutionRecord(
                execution_id=sha256(f"{tenant_id}:{idempotency_key}:{digest}".encode()).hexdigest(),
                tenant_id=tenant_id,
                incident_id=str(preview["incident_id"]),
                action_digest=digest,
                idempotency_key=idempotency_key,
                status=status,
                environment_id=self._environment_id,
                completed_at=datetime.now(timezone.utc).isoformat(),
            )
            self._records[idempotency_key] = (digest, record)
            return record
