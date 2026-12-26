"""Real PostgreSQL integration tests for durable tenant-isolated ZX-ASI cases."""
from datetime import datetime, timezone
from uuid import uuid4

import os
import pytest

from backend.app.postgres_incident_repository import PostgresIncidentRepository
from backend.app.postgres_audit_chain import PostgresAuditChainRepository


TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"

pytestmark = pytest.mark.skipif(
    not os.getenv("ZENTRAX_POSTGRES_DSN"),
    reason="PostgreSQL integration DSN is not configured",
)


def _report():
    signal_id = f"cloud_control_plane:{uuid4()}"
    observed_at = datetime.now(timezone.utc).isoformat()
    return {
        "status": "analysis_only",
        "incidents": [{
            "incident_id": "hypothesis-1",
            "scope_id": f"ci-scope-{uuid4()}",
            "status": "correlation_hypothesis_requires_investigation",
            "severity": "high",
            "signal_count": 1,
            "signal_ids": [signal_id],
            "evidence_refs": [f"evidence:{signal_id}"],
            "timeline": [{
                "signal_id": signal_id,
                "observed_at": observed_at,
                "category": "public_ingress_opened",
                "severity": "high",
                "source": "cloud_control_plane",
                "summary": "CI authorized telemetry fixture",
                "confidence": "medium",
                "evidence_refs": [f"evidence:{signal_id}"],
            }],
        }],
    }


def test_incident_cases_persist_with_forced_tenant_isolation_and_audit():
    repository = PostgresIncidentRepository()
    report = _report()
    created = repository.persist_correlation(tenant_id=TENANT_A, report=report)
    assert len(created) == 1
    case_id = created[0]["case_id"]
    assert created[0]["status"] == "open"

    visible_to_a = repository.list_cases(tenant_id=TENANT_A, limit=100)
    assert any(item["case_id"] == case_id for item in visible_to_a)
    assert repository.list_cases(tenant_id=TENANT_B, limit=100) == []

    updated = repository.update_case_status(
        tenant_id=TENANT_A,
        case_id=case_id,
        status="investigating",
    )
    assert updated["status"] == "investigating"
    assert repository.list_cases(tenant_id=TENANT_B, limit=100) == []

    audit = PostgresAuditChainRepository().verify(tenant_id=TENANT_A)
    assert audit["valid"] is True
    assert audit["checked_events"] >= 1


def test_reprocessing_same_signal_set_deduplicates_to_same_case():
    repository = PostgresIncidentRepository()
    report = _report()
    first = repository.persist_correlation(tenant_id=TENANT_A, report=report)
    second = repository.persist_correlation(tenant_id=TENANT_A, report=report)
    assert first[0]["case_id"] == second[0]["case_id"]
    matching = [
        item for item in repository.list_cases(tenant_id=TENANT_A, limit=500)
        if item["fingerprint"] == first[0]["fingerprint"]
    ]
    assert len(matching) == 1
