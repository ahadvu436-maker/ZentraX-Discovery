"""Deterministic, evidence-backed detection over authorized telemetry.

This module performs offline analysis only. It does not collect telemetry, scan
networks, call cloud APIs, or execute containment/remediation actions.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from asi_core.agents.common import Finding

_MAX_EVENTS = 5000
_MAX_TEXT = 500
_ALLOWED_SOURCES = {
    "identity_provider",
    "cloud_control_plane",
    "backup_service",
    "endpoint_security",
    "platform_worker",
}

# These are normalized event names emitted by an authorized telemetry adapter.
# A matching event is a signal for investigation, not proof of compromise.
_RULES: dict[str, tuple[str, str, str, str]] = {
    "privilege_grant_added": (
        "IDENTITY_PRIVILEGE_GRANT_ADDED", "high",
        "A privilege grant was added",
        "Verify the actor, approval ticket, target principal and least-privilege justification.",
    ),
    "suspicious_session_reuse": (
        "IDENTITY_SESSION_REUSE_SUSPECTED", "high",
        "Potentially suspicious session reuse was reported",
        "Correlate identity-provider session, device and authentication evidence; revoke only through an approved response process.",
    ),
    "public_ingress_opened": (
        "CLOUD_PUBLIC_INGRESS_OPENED", "high",
        "A public ingress rule was added or broadened",
        "Verify intended exposure, affected resource, source ranges and owner approval.",
    ),
    "audit_logging_disabled": (
        "CLOUD_AUDIT_LOGGING_DISABLED", "critical",
        "Cloud audit logging was disabled",
        "Validate the control-plane event and restore approved logging only through an authorized change process.",
    ),
    "backup_retention_reduced": (
        "BACKUP_RETENTION_REDUCED", "high",
        "Backup retention was reduced",
        "Compare with the approved retention policy and verify whether protected recovery points remain available.",
    ),
    "backup_delete_protection_disabled": (
        "BACKUP_DELETE_PROTECTION_DISABLED", "critical",
        "Backup deletion protection was disabled",
        "Treat backup integrity as unverified; preserve independent immutable copies and investigate the actor and change.",
    ),
    "startup_persistence_indicator": (
        "ENDPOINT_PERSISTENCE_INDICATOR", "high",
        "An endpoint persistence indicator was reported",
        "Validate the endpoint evidence and timeline with authorized EDR/forensic telemetry; this signal alone does not confirm malware.",
    ),
    "worker_lease_failure_burst": (
        "PLATFORM_WORKER_LEASE_FAILURE_BURST", "medium",
        "A burst of worker lease failures was reported",
        "Inspect worker health, queue ownership, retry behavior and possible service disruption.",
    ),
}

@dataclass(frozen=True)
class DetectionReport:
    status: str
    events_reviewed: int
    events_matched: int
    findings: tuple[Finding, ...]
    limitations: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "events_reviewed": self.events_reviewed,
            "events_matched": self.events_matched,
            "findings": [
                {
                    "code": f.code,
                    "severity": f.severity,
                    "title": f.title,
                    "description": f.description,
                    "evidence_refs": list(f.evidence_refs),
                    "confidence": f.confidence,
                    "recommendation": f.recommendation,
                }
                for f in self.findings
            ],
            "limitations": list(self.limitations),
        }


def _required_text(event: dict[str, Any], key: str) -> str:
    value = event.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > _MAX_TEXT:
        raise ValueError(f"each event requires a non-empty {key} of at most {_MAX_TEXT} characters")
    return value.strip()


def _validate_timestamp(value: str) -> None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("observed_at must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("observed_at must include a timezone offset")


class DetectionEngine:
    """Analyze normalized events from an upstream tenant-authorized evidence store."""

    def analyze(self, payload: dict[str, Any]) -> DetectionReport:
        if not isinstance(payload, dict):
            raise ValueError("payload must be an object")
        events = payload.get("events")
        if not isinstance(events, list) or len(events) > _MAX_EVENTS:
            raise ValueError(f"events must be a list with at most {_MAX_EVENTS} records")

        seen_ids: set[str] = set()
        findings: list[Finding] = []
        matched = 0
        for index, event in enumerate(events):
            if not isinstance(event, dict):
                raise ValueError(f"event {index} must be an object")
            event_id = _required_text(event, "event_id")
            if event_id in seen_ids:
                raise ValueError("duplicate event_id values are not accepted")
            seen_ids.add(event_id)
            source = _required_text(event, "source")
            if source not in _ALLOWED_SOURCES:
                raise ValueError(f"event {event_id} has an unsupported telemetry source")
            event_type = _required_text(event, "event_type")
            observed_at = _required_text(event, "observed_at")
            _validate_timestamp(observed_at)
            evidence_ref = _required_text(event, "evidence_ref")
            _required_text(event, "scope_id")
            _required_text(event, "authorization_reference")
            if event.get("authorized_scope") is not True:
                raise ValueError(f"event {event_id} is not affirmatively marked as authorized scope")

            rule = _RULES.get(event_type)
            if rule is None:
                continue
            matched += 1
            code, severity, title, recommendation = rule
            # Source/type pairing prevents a mislabeled event from silently
            # acquiring a high-severity interpretation.
            expected_sources = {
                "privilege_grant_added": {"identity_provider", "cloud_control_plane"},
                "suspicious_session_reuse": {"identity_provider"},
                "public_ingress_opened": {"cloud_control_plane"},
                "audit_logging_disabled": {"cloud_control_plane"},
                "backup_retention_reduced": {"backup_service", "cloud_control_plane"},
                "backup_delete_protection_disabled": {"backup_service", "cloud_control_plane"},
                "startup_persistence_indicator": {"endpoint_security"},
                "worker_lease_failure_burst": {"platform_worker"},
            }[event_type]
            if source not in expected_sources:
                raise ValueError(f"event {event_id} source does not match event_type")
            findings.append(Finding(
                code=code,
                severity=severity,
                title=title,
                description=(
                    f"Authorized telemetry reported '{event_type}' at {observed_at}. "
                    "This is a detection signal, not proof of compromise or malicious intent."
                ),
                evidence_refs=(evidence_ref,),
                confidence="medium",
                recommendation=recommendation,
            ))

        findings.sort(key=lambda item: ({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(item.severity, 5), item.code, item.evidence_refs))
        return DetectionReport(
            status="analysis_only",
            events_reviewed=len(events),
            events_matched=matched,
            findings=tuple(findings),
            limitations=(
                "Only supplied normalized telemetry is analyzed; this engine does not collect or verify source events.",
                "An alert is a signal for investigation, not proof of compromise or attribution.",
                "Tenant isolation and authorization must be enforced by the caller before evidence reaches this engine.",
                "No network requests, cloud changes, containment, credential revocation, failover or restore actions are performed.",
                "Unknown event types are not evaluated; detection coverage is limited to the explicit rule set.",
            ),
        )
