"""Rule-based risk analysis. Findings always carry collected evidence."""
from __future__ import annotations
from typing import Any, Iterable

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _public_ingress_evidence(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    permissions = metadata.get("ip_permissions")
    if not isinstance(permissions, list):
        return []
    exposed: list[dict[str, Any]] = []
    for permission in permissions:
        if not isinstance(permission, dict):
            continue
        cidrs: list[str] = []
        for item in permission.get("ip_ranges", permission.get("IpRanges", [])) or []:
            if isinstance(item, dict) and item.get("cidr") in {"0.0.0.0/0", "0.0.0.0/0"}:
                cidrs.append(str(item["cidr"]))
            elif isinstance(item, dict) and item.get("CidrIp") == "0.0.0.0/0":
                cidrs.append("0.0.0.0/0")
        for item in permission.get("ipv6_ranges", permission.get("Ipv6Ranges", [])) or []:
            if isinstance(item, dict) and item.get("CidrIpv6") == "::/0":
                cidrs.append("::/0")
        # Normalized Azure/GCP adapters may provide source_ranges directly.
        for cidr in permission.get("source_ranges", []) or []:
            if cidr in {"0.0.0.0/0", "::/0", "*", "Internet", "Any"}:
                cidrs.append(str(cidr))
        if not cidrs:
            continue
        protocol = str(permission.get("ip_protocol", permission.get("IpProtocol", permission.get("protocol", "tcp")))).lower()
        start = permission.get("from_port", permission.get("FromPort", permission.get("port_start")))
        end = permission.get("to_port", permission.get("ToPort", permission.get("port_end")))
        try:
            start_port = int(start) if start is not None else None
            end_port = int(end) if end is not None else start_port
        except (TypeError, ValueError):
            start_port = end_port = None
        exposed.append({
            "cidr_ranges": sorted(set(cidrs)),
            "protocol": protocol,
            "from_port": start_port,
            "to_port": end_port,
        })
    return exposed


def analyze_risks(assets: Iterable[dict[str, Any]], dependency_map: dict[str, Any] | None = None, backup_analysis: dict[str, Any] | None = None) -> dict[str, Any]:
    records = [dict(item) for item in assets]
    findings: list[dict[str, Any]] = []
    graph = dependency_map or {"blast_radius": {}}
    backup = backup_analysis or {"findings": []}
    for item in records:
        asset_id = str(item.get("id") or item.get("resource_id") or item.get("arn") or item.get("name") or "unknown")
        metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else item
        public = metadata.get("publicly_accessible") is True or metadata.get("public_access") is True
        if public:
            findings.append({"asset_id": asset_id, "severity": "high", "code": "PUBLICLY_ACCESSIBLE_ASSET", "evidence": {"publicly_accessible": True}, "message": "Collected metadata explicitly marks this asset as publicly accessible."})
        public_ingress = _public_ingress_evidence(metadata)
        if public_ingress:
            admin_ports = {22, 3389, 5985, 5986}
            admin_exposed = any(
                item["protocol"] in {"-1", "all", "*", "tcp", "6", "udp", "17"}
                and (
                    item["protocol"] in {"-1", "all", "*"}
                    or (
                        item["from_port"] is None and item["to_port"] is None
                    )
                    or (
                        item["from_port"] is not None
                        and item["to_port"] is not None
                        and any(item["from_port"] <= port <= item["to_port"] for port in admin_ports)
                    )
                )
                for item in public_ingress
            )
            findings.append({
                "asset_id": asset_id,
                "severity": "critical" if admin_exposed else "high",
                "code": "PUBLIC_ADMIN_PORT_EXPOSED" if admin_exposed else "PUBLIC_INGRESS_CIDR",
                "evidence": {"public_ingress_rules": public_ingress},
                "message": (
                    "A public ingress rule exposes an administrative port or all protocols."
                    if admin_exposed else
                    "A security rule permits ingress from the entire IPv4 or IPv6 internet."
                ),
            })
        encryption_field = next(
            (
                field for field in ("storage_encrypted", "encrypted")
                if metadata.get(field) is False
            ),
            None,
        )
        if encryption_field is not None:
            findings.append({
                "asset_id": asset_id,
                "severity": "high",
                "code": "UNENCRYPTED_ASSET",
                "evidence": {encryption_field: False},
                "message": "Collected metadata explicitly indicates encryption is disabled.",
            })
        if metadata.get("status") and str(metadata["status"]).lower() in {"failed", "unhealthy", "error"}:
            findings.append({"asset_id": asset_id, "severity": "medium", "code": "UNHEALTHY_ASSET_STATUS", "evidence": {"status": metadata["status"]}, "message": "Collected asset status indicates a failure or unhealthy state."})
        blast = int(graph.get("blast_radius", {}).get(asset_id, 0) or 0)
        if blast >= 5:
            findings.append({"asset_id": asset_id, "severity": "medium", "code": "HIGH_DEPENDENCY_BLAST_RADIUS", "evidence": {"dependent_asset_count": blast}, "message": "Five or more discovered assets explicitly depend on this asset."})
    for item in backup.get("findings", []):
        if isinstance(item, dict) and item.get("asset_id") and item.get("code") and item.get("evidence"):
            findings.append(dict(item))
    findings.sort(key=lambda item: (SEVERITY_ORDER.get(str(item.get("severity", "info")).lower(), 99), str(item.get("asset_id", "")), str(item.get("code", ""))))
    counts = {severity: sum(1 for item in findings if item.get("severity") == severity) for severity in SEVERITY_ORDER}
    return {"finding_count": len(findings), "severity_counts": counts, "findings": findings, "method": "deterministic_rules", "limitations": ["Only explicit collected evidence is evaluated.", "Absence of a finding does not prove an asset is secure.", "Rules are an initial assessment profile, not a certification or guarantee."]}
