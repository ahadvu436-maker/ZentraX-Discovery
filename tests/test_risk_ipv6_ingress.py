from risk_analysis.engine import analyze_risks


def test_normalized_ingress_cidr_detects_ipv6_internet_range():
    result = analyze_risks([
        {
            "id": "security-group-1",
            "metadata": {
                "ip_permissions": [
                    {
                        "ip_ranges": [{"cidr": "::/0"}],
                        "protocol": "tcp",
                        "port_start": 443,
                        "port_end": 443,
                    }
                ]
            },
        }
    ])

    finding = next(item for item in result["findings"] if item["code"] == "PUBLIC_INGRESS_CIDR")
    assert finding["severity"] == "high"
    assert finding["evidence"]["public_ingress_rules"][0]["cidr_ranges"] == ["::/0"]
