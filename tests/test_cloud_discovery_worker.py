import pytest

from backend.app.cloud_discovery_worker import configured_tenant_ids


TENANT_A = "11111111-1111-4111-8111-111111111111"
TENANT_B = "22222222-2222-4222-8222-222222222222"


def test_worker_accepts_explicit_multi_tenant_allowlist(monkeypatch):
    monkeypatch.setenv("ZENTRAX_WORKER_TENANT_IDS", f"{TENANT_A}, {TENANT_B}")
    monkeypatch.delenv("ZENTRAX_WORKER_TENANT_ID", raising=False)
    assert configured_tenant_ids() == (TENANT_A, TENANT_B)


def test_worker_supports_legacy_single_tenant_configuration(monkeypatch):
    monkeypatch.delenv("ZENTRAX_WORKER_TENANT_IDS", raising=False)
    monkeypatch.setenv("ZENTRAX_WORKER_TENANT_ID", TENANT_A)
    assert configured_tenant_ids() == (TENANT_A,)


def test_worker_rejects_duplicate_tenant_ids(monkeypatch):
    monkeypatch.setenv("ZENTRAX_WORKER_TENANT_IDS", f"{TENANT_A},{TENANT_A}")
    with pytest.raises(ValueError, match="duplicates"):
        configured_tenant_ids()


def test_worker_rejects_invalid_or_missing_tenant_ids(monkeypatch):
    monkeypatch.setenv("ZENTRAX_WORKER_TENANT_IDS", "not-a-uuid")
    monkeypatch.delenv("ZENTRAX_WORKER_TENANT_ID", raising=False)
    with pytest.raises(ValueError):
        configured_tenant_ids()
    monkeypatch.delenv("ZENTRAX_WORKER_TENANT_IDS", raising=False)
    with pytest.raises(ValueError, match="Set ZENTRAX_WORKER"):
        configured_tenant_ids()
