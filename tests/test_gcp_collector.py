from types import SimpleNamespace

import pytest

from connectors.gcp.collector import GcpDiscoveryCollector, GcpScope


class FakeGcpClient:
    def __init__(self, items):
        self.items = items
        self.requests = []

    def search_all_resources(self, request):
        self.requests.append(request)
        return iter(self.items)


def test_gcp_scope_requires_explicit_unique_project_ids():
    with pytest.raises(ValueError):
        GcpScope(()).validate()
    with pytest.raises(ValueError):
        GcpScope(("bad project",)).validate()
    with pytest.raises(ValueError):
        GcpScope(("valid-proj", "valid-proj")).validate()


def test_gcp_collector_normalizes_compute_sql_storage_and_backup():
    client = FakeGcpClient([
        SimpleNamespace(asset_type="compute.googleapis.com/Instance",
                       name="//compute.googleapis.com/projects/demo/zones/us-central1-a/instances/web",
                       display_name="web", location="us-central1-a", state="RUNNING",
                       additional_attributes={"networkInterfaces": [{
                           "network": "https://www.googleapis.com/compute/v1/projects/demo/global/networks/vpc",
                           "subnetwork": "https://www.googleapis.com/compute/v1/projects/demo/regions/us-central1/subnetworks/subnet",
                       }]}),
        SimpleNamespace(asset_type="compute.googleapis.com/Network",
                       name="//compute.googleapis.com/projects/demo/global/networks/vpc",
                       display_name="vpc", location="global", state=""),
        SimpleNamespace(asset_type="compute.googleapis.com/Subnetwork",
                       name="//compute.googleapis.com/projects/demo/regions/us-central1/subnetworks/subnet",
                       display_name="subnet", location="us-central1", state=""),
        SimpleNamespace(asset_type="sqladmin.googleapis.com/Instance",
                       name="//sqladmin.googleapis.com/projects/demo/instances/db",
                       display_name="db", location="us-central1", state="RUNNABLE",
                       additional_attributes={}),
        SimpleNamespace(asset_type="storage.googleapis.com/Bucket",
                       name="//storage.googleapis.com/projects/_/buckets/data",
                       display_name="data", location="US", state=""),
        SimpleNamespace(asset_type="backupdr.googleapis.com/BackupVault",
                       name="//backupdr.googleapis.com/projects/demo/locations/us/backupVaults/v1",
                       display_name="vault", location="us", state=""),
        SimpleNamespace(asset_type="compute.googleapis.com/Firewall",
                       name="//compute.googleapis.com/projects/demo/global/firewalls/public-ssh",
                       display_name="public-ssh", location="global", state="",
                       additional_attributes={
                           "direction": "INGRESS",
                           "sourceRanges": ["0.0.0.0/0"],
                           "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                       }),
    ])
    result = GcpDiscoveryCollector(GcpScope(("demo-project",)), client=client).collect()
    assert client.requests == [{
        "scope": "projects/demo-project", "query": "", "asset_types": []
    }]
    assert {a["asset_type"] for a in result["assets"]} == {
        "compute_instance", "database_instance", "storage_bucket", "backup_configuration",
        "network_security_group", "virtual_network", "network_subnet"
    }
    instance = next(a for a in result["assets"] if a["asset_type"] == "compute_instance")
    assert set(instance["observed"]["references"]) == {
        "//compute.googleapis.com/projects/demo/global/networks/vpc",
        "//compute.googleapis.com/projects/demo/regions/us-central1/subnetworks/subnet",
    }
    firewall = next(a for a in result["assets"] if a["asset_type"] == "network_security_group")
    assert firewall["observed"]["ip_permissions"][0]["source_ranges"] == ["0.0.0.0/0"]
    assert firewall["observed"]["ip_permissions"][0]["from_port"] == 22
    assert result["collection_errors"] == []


def test_gcp_collection_error_is_reported_per_project():
    class Broken:
        def search_all_resources(self, request):
            raise RuntimeError("permission denied")
    result = GcpDiscoveryCollector(GcpScope(("demo-project",)), client=Broken()).collect()
    assert result["collection_errors"] == [{
        "service": "cloud_asset_inventory", "project_id": "demo-project",
        "error": "RuntimeError"
    }]


@pytest.mark.parametrize("project_id", ["abc", "abcde", "invalid-", "UpperCase", "bad_project", "a" * 31])
def test_gcp_scope_rejects_invalid_project_id_shapes(project_id):
    with pytest.raises(ValueError):
        GcpScope((project_id,)).validate()


@pytest.mark.parametrize("project_id", ["valid1", "demo-project", "project-123"])
def test_gcp_scope_accepts_valid_project_id_shapes(project_id):
    GcpScope((project_id,)).validate()
