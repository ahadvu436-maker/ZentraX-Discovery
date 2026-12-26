import pytest

from risk_analysis.engine import analyze_risks


@pytest.mark.parametrize(
    ("storage_encrypted", "expected_finding"),
    [(True, False), (False, True), (None, False)],
)
def test_risk_analysis_uses_rds_storage_encryption_evidence(
    storage_encrypted, expected_finding
):
    result = analyze_risks([{
        "id": "rds-prod",
        "asset_type": "database_instance",
        "provider": "aws",
        "metadata": {"storage_encrypted": storage_encrypted},
    }])

    findings = [
        item for item in result["findings"]
        if item["code"] == "UNENCRYPTED_ASSET"
    ]
    assert bool(findings) is expected_finding
    if expected_finding:
        assert findings[0]["evidence"] == {"storage_encrypted": False}


def test_public_ipv4_ingress_on_admin_port_is_critical():
    result = analyze_risks([{
        "id": "sg-admin",
        "type": "network_security_group",
        "provider": "aws",
        "metadata": {
            "ip_permissions": [{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }]
        },
    }])
    finding = next(item for item in result["findings"]
                   if item["code"] == "PUBLIC_ADMIN_PORT_EXPOSED")
    assert finding["severity"] == "critical"
    assert finding["evidence"]["public_ingress_rules"][0]["cidr_ranges"] == ["0.0.0.0/0"]


def test_public_ipv6_ingress_on_all_ports_is_critical():
    result = analyze_risks([{
        "id": "sg-v6",
        "type": "network_security_group",
        "provider": "aws",
        "metadata": {
            "ip_permissions": [{
                "IpProtocol": "-1",
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }]
        },
    }])
    finding = next(item for item in result["findings"]
                   if item["code"] == "PUBLIC_ADMIN_PORT_EXPOSED")
    assert finding["severity"] == "critical"


def test_public_ingress_from_any_internet_source_is_high():
    result = analyze_risks([{
        "id": "nsg-web",
        "type": "network_security_group",
        "provider": "azure",
        "metadata": {
            "ip_permissions": [{
                "protocol": "tcp",
                "from_port": 443,
                "to_port": 443,
                "source_ranges": ["Internet"],
            }]
        },
    }])
    finding = next(item for item in result["findings"]
                   if item["code"] == "PUBLIC_INGRESS_CIDR")
    assert finding["severity"] == "high"


def test_private_ingress_rule_does_not_create_public_exposure_finding():
    result = analyze_risks([{
        "id": "sg-private",
        "type": "network_security_group",
        "provider": "aws",
        "metadata": {
            "ip_permissions": [{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            }]
        },
    }])
    assert not any(item["code"] in {
        "PUBLIC_ADMIN_PORT_EXPOSED", "PUBLIC_INGRESS_CIDR"
    } for item in result["findings"])
