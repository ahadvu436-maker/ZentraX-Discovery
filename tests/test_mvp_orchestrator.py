from __future__ import annotations

import pytest

from backend.app import mvp_orchestrator


def test_unified_orchestrator_composes_inventory_dependency_backup_and_risk(monkeypatch):
    provider_result = {
        "provider": "aws",
        "assets": [
            {
                "provider": "aws", "asset_type": "compute_instance",
                "resource_id": "i-web", "name": "web",
                "observed": {"vpc_id": "vpc-1", "publicly_accessible": True},
                "evidence_source": "ec2.describe_instances",
            },
            {
                "provider": "aws", "asset_type": "virtual_network",
                "resource_id": "vpc-1", "name": "network",
                "observed": {"cidr_block": "10.0.0.0/16"},
                "evidence_source": "ec2.describe_vpcs",
            },
            {
                "provider": "aws", "asset_type": "backup_plan",
                "resource_id": "backup-plan-1", "name": "backup",
                "observed": {},
                "evidence_source": "backup.describe_backup_plans",
            },
        ],
        "collection_errors": [],
        "limitations": ["Read-only inventory."],
    }
    calls = {}

    def fake_collect(**kwargs):
        calls.update(kwargs)
        return provider_result

    verified = {}
    monkeypatch.setattr(mvp_orchestrator, "verify_registered_authorization", lambda **kwargs: verified.update(kwargs))
    monkeypatch.setattr(mvp_orchestrator, "run_authorized_cloud_discovery", fake_collect)
    result = mvp_orchestrator.run_unified_discovery(
        provider="AWS", tenant_id="tenant-a", authorization_reference="CHANGE-123",
        account_id="123456789012", regions=("us-east-1",),
    )

    assert result["status"] == "completed"
    assert result["read_only"] is True
    assert result["asset_count"] == 3
    assert result["dependencies"]["edges"][0]["source"] == "i-web"
    assert any(f["code"] == "PUBLICLY_ACCESSIBLE_ASSET"
               for f in result["risk_analysis"]["findings"])
    assert result["backup_analysis"]["backup_asset_count"] == 1
    assert calls["provider"] == "aws"
    assert calls["account_id"] == "123456789012"
    assert verified == {
        "tenant_id": "tenant-a", "reference": "CHANGE-123",
        "provider": "aws", "requested_scope": ("123456789012", "us-east-1"),
    }


def test_unified_orchestrator_marks_collection_errors_as_partial(monkeypatch):
    monkeypatch.setattr(mvp_orchestrator, "verify_registered_authorization", lambda **kwargs: None)
    monkeypatch.setattr(
        mvp_orchestrator, "run_authorized_cloud_discovery",
        lambda **kwargs: {
            "provider": "gcp", "assets": [],
            "collection_errors": [{"service": "asset_inventory", "error": "PermissionDenied"}],
            "limitations": [],
        },
    )
    result = mvp_orchestrator.run_unified_discovery(
        provider="gcp", tenant_id="tenant-a", authorization_reference="AUTH-456",
        project_ids=("sample-project",),
    )
    assert result["status"] == "partial"
    assert result["asset_count"] == 0
    assert result["collection_errors"][0]["error"] == "PermissionDenied"


@pytest.mark.parametrize("provider,reference", [
    ("unknown", "AUTH-1"), ("aws", ""), ("aws", "   "),
])
def test_unified_orchestrator_rejects_invalid_provider_or_authorization(provider, reference):
    with pytest.raises(ValueError):
        mvp_orchestrator.run_unified_discovery(
            provider=provider, tenant_id="tenant-a", authorization_reference=reference,
            account_id="123456789012", regions=("us-east-1",),
        )


def test_normalizer_does_not_invent_resource_ids():
    assets = mvp_orchestrator._normalize_assets({
        "provider": "azure",
        "assets": [{"provider": "azure", "asset_type": "cloud_resource", "name": "missing-id"}],
    })
    assert assets == []



def test_unified_orchestrator_denies_before_provider_collection(monkeypatch):
    from backend.app.auth.authorization import AuthorizationDenied

    provider_called = False

    def deny(**kwargs):
        raise AuthorizationDenied("authorization not registered")

    def collect(**kwargs):
        nonlocal provider_called
        provider_called = True
        raise AssertionError("provider must not be contacted")

    monkeypatch.setattr(mvp_orchestrator, "verify_registered_authorization", deny)
    monkeypatch.setattr(mvp_orchestrator, "run_authorized_cloud_discovery", collect)

    with pytest.raises(AuthorizationDenied):
        mvp_orchestrator.run_unified_discovery(
            provider="aws", tenant_id="tenant-a",
            authorization_reference="MISSING",
            account_id="123456789012", regions=("us-east-1",),
        )

    assert provider_called is False


@pytest.mark.parametrize(
    "provider,kwargs,expected_scope",
    [
        ("azure", {"subscription_ids": ("sub-a", "sub-b")}, ("sub-a", "sub-b")),
        ("gcp", {"project_ids": ("project-a",)}, ("project-a",)),
    ],
)
def test_unified_orchestrator_checks_provider_specific_scope(
    monkeypatch, provider, kwargs, expected_scope
):
    verified = {}
    monkeypatch.setattr(
        mvp_orchestrator, "verify_registered_authorization",
        lambda **values: verified.update(values),
    )
    monkeypatch.setattr(
        mvp_orchestrator, "run_authorized_cloud_discovery",
        lambda **values: {
            "provider": provider, "assets": [],
            "collection_errors": [], "limitations": [],
        },
    )

    mvp_orchestrator.run_unified_discovery(
        provider=provider, tenant_id="tenant-a",
        authorization_reference="AUTH-SCOPE", **kwargs,
    )

    assert verified["requested_scope"] == expected_scope
    assert verified["provider"] == provider
