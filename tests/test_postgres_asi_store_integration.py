"""PostgreSQL integration tests for tenant-isolated ZX-ASI persistence."""
import os

import pytest

DSN = os.getenv("ZENTRAX_POSTGRES_DSN")
ADMIN_DSN = os.getenv("POSTGRES_ADMIN_DSN")
pytestmark = pytest.mark.skipif(
    not DSN or not ADMIN_DSN,
    reason="PostgreSQL integration DSNs are not configured",
)


def test_asi_memory_and_knowledge_are_durable_and_tenant_isolated():
    import psycopg

    from backend.app.postgres_asi_store import PostgresASIStore

    tenant_a = "11111111-1111-4111-8111-111111111111"
    tenant_b = "22222222-2222-4222-8222-222222222222"
    store = PostgresASIStore(dsn=DSN)
    document_ids = []
    try:
        store.put_memory(
            tenant_id=tenant_a, key="assistant_context",
            value={"environment": "production", "owner_team": "platform"},
        )
        store.put_memory(
            tenant_id=tenant_b, key="assistant_context",
            value={"environment": "development", "owner_team": "sandbox"},
        )
        assert store.get_memory(tenant_id=tenant_a, key="assistant_context")["value"]["environment"] == "production"
        assert store.get_memory(tenant_id=tenant_b, key="assistant_context")["value"]["environment"] == "development"

        document = store.add_document(
            tenant_id=tenant_a,
            source="customer-runbook",
            content="Production database recovery requires the platform owner and a verified restore drill.",
        )
        document_ids.append(document["document_id"])
        assert store.search_documents(tenant_id=tenant_a, query="verified restore", limit=5)
        assert store.search_documents(tenant_id=tenant_b, query="verified restore", limit=5) == []

        assert store.delete_memory(tenant_id=tenant_a, key="assistant_context")
        assert store.get_memory(tenant_id=tenant_a, key="assistant_context") is None
        assert store.get_memory(tenant_id=tenant_b, key="assistant_context") is not None
    finally:
        with psycopg.connect(ADMIN_DSN) as admin:
            admin.execute(
                "DELETE FROM asi_memory_records WHERE tenant_id IN (%s, %s)",
                (tenant_a, tenant_b),
            )
            admin.execute(
                "DELETE FROM asi_knowledge_documents WHERE tenant_id IN (%s, %s)",
                (tenant_a, tenant_b),
            )
