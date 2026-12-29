from risk_analysis.engine import analyze_risks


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


def test_rds_storage_encryption_true_does_not_create_unencrypted_finding():
    result = analyze_risks([{
        "id": "db-encrypted",
        "provider": "aws",
        "type": "database_instance",
        "metadata": {"storage_encrypted": True},
    }])

    assert not any(item["code"] == "UNENCRYPTED_ASSET" for item in result["findings"])


def test_rds_storage_encryption_false_creates_finding_with_source_evidence():
    result = analyze_risks([{
        "id": "db-unencrypted",
        "provider": "aws",
        "type": "database_instance",
        "metadata": {"storage_encrypted": False},
    }])

    finding = next(item for item in result["findings"]
                   if item["code"] == "UNENCRYPTED_ASSET")
    assert finding["severity"] == "high"
    assert finding["evidence"] == {"storage_encrypted": False}


def test_rds_unknown_storage_encryption_does_not_create_finding():
    result = analyze_risks([{
        "id": "db-unknown",
        "provider": "aws",
        "type": "database_instance",
        "metadata": {"storage_encrypted": None},
    }])

    assert not any(item["code"] == "UNENCRYPTED_ASSET" for item in result["findings"])


def test_missing_rds_storage_encryption_does_not_create_finding():
    result = analyze_risks([{
        "id": "db-missing-encryption",
        "provider": "aws",
        "type": "database_instance",
        "metadata": {},
    }])

    assert not any(item["code"] == "UNENCRYPTED_ASSET" for item in result["findings"])


def test_explicit_rds_storage_encryption_false_is_not_masked_by_unknown_encrypted():
    result = analyze_risks([{
        "id": "db-explicit-storage-encryption",
        "provider": "aws",
        "type": "database_instance",
        "metadata": {"encrypted": None, "storage_encrypted": False},
    }])

    finding = next(item for item in result["findings"]
                   if item["code"] == "UNENCRYPTED_ASSET")
    assert finding["evidence"] == {"storage_encrypted": False}

def test_rds_storage_encryption_false_is_not_masked_by_legacy_true_value():
    result = analyze_risks([{
        "id": "db-rds-conflicting-evidence",
        "provider": "aws",
        "type": "database_instance",
        "metadata": {"storage_encrypted": False, "encrypted": True},
    }])

    finding = next(item for item in result["findings"]
                   if item["code"] == "UNENCRYPTED_ASSET")
    assert finding["evidence"] == {"storage_encrypted": False}


def test_legacy_encrypted_false_still_creates_unencrypted_finding():
    result = analyze_risks([{
        "id": "legacy-encrypted-field",
        "provider": "aws",
        "type": "block_storage_volume",
        "metadata": {"encrypted": False},
    }])

    finding = next(item for item in result["findings"]
                   if item["code"] == "UNENCRYPTED_ASSET")
    assert finding["evidence"] == {"encrypted": False}
