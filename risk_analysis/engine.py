"""Rule-based risk analysis. Findings always carry collected evidence."""
from __future__ import annotations
from typing import Any, Iterable

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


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
        encrypted = metadata.get("encrypted")
        if encrypted is False:
            findings.append({"asset_id": asset_id, "severity": "high", "code": "UNENCRYPTED_ASSET", "evidence": {"encrypted": False}, "message": "Collected metadata explicitly indicates encryption is disabled."})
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
