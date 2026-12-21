from types import SimpleNamespace

import pytest

from connectors.azure.collector import AzureDiscoveryCollector, AzureScope


SUB = "11111111-1111-4111-8111-111111111111"


class FakeAzureClient:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.requests = []

    def resources(self, request):
        self.requests.append(request)
        return next(self.responses)


def test_azure_scope_rejects_invalid_and_duplicate_subscriptions():
    with pytest.raises(ValueError):
        AzureScope(("not-a-uuid",)).validate()
    with pytest.raises(ValueError):
        AzureScope((SUB, SUB)).validate()


def test_azure_collector_pages_inventory_and_classifies_backup():
    client = FakeAzureClient([
        SimpleNamespace(data=[
            {"id": f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1",
             "name": "vm1", "type": "Microsoft.Compute/virtualMachines",
             "location": "eastus", "subscriptionId": SUB, "resourceGroup": "rg",
             "properties": {"provisioningState": "Succeeded"}},
            {"id": f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.RecoveryServices/vaults/v1",
             "name": "vault1", "type": "Microsoft.RecoveryServices/vaults",
             "location": "eastus", "subscriptionId": SUB, "resourceGroup": "rg",
             "properties": {}},
            {"id": f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg1",
             "name": "nsg1", "type": "Microsoft.Network/networkSecurityGroups",
             "location": "eastus", "subscriptionId": SUB, "resourceGroup": "rg",
             "properties": {"securityRules": [{
                 "direction": "Inbound", "access": "Allow", "protocol": "Tcp",
                 "sourceAddressPrefix": "Internet", "destinationPortRange": "22"
             }]}},
        ], skip_token="next"),
        SimpleNamespace(data=[], skip_token=None),
    ])
    result = AzureDiscoveryCollector(AzureScope((SUB,)), client=client).collect()
    assert len(client.requests) == 2
    assert {a["asset_type"] for a in result["assets"]} == {
        "compute_instance", "backup_configuration", "network_security_group"
    }
    nsg = next(a for a in result["assets"] if a["asset_type"] == "network_security_group")
    assert nsg["observed"]["ip_permissions"][0]["source_ranges"] == ["Internet"]
    assert nsg["observed"]["ip_permissions"][0]["from_port"] == 22
    assert result["collection_errors"] == []
    assert all("write" not in str(r.query).lower() for r in client.requests)


def test_azure_collection_error_is_reported():
    class Broken:
        def resources(self, request):
            raise RuntimeError("denied")
    result = AzureDiscoveryCollector(AzureScope((SUB,)), client=Broken()).collect()
    assert result["collection_errors"] == [
        {"service": "azure_resource_graph", "error": "RuntimeError"}
    ]
