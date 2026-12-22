"""Bridge persisted ZentraX Discovery scans into the ZX-ASI specialist workflow.

Only tenant-scoped, already-persisted scan evidence is accepted. This module never
starts scans, calls cloud APIs, changes infrastructure, or initiates recovery.
"""
from __future__ import annotations

from typing import Any

from asi_core.agents.defaults import build_default_registry
from asi_core.orchestration.workflow import AnalysisWorkflow


def _observed(asset: dict[str, Any]) -> dict[str, Any]:
    evidence = asset.get("evidence")
    if not isinstance(evidence, dict):
        return {}
    observed = evidence.get("observed")
    return observed if isinstance(observed, dict) else {}


def build_scan_tasks(scan: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Convert the persisted scan repository shape into bounded specialist inputs."""
    if not isinstance(scan, dict) or not isinstance(scan.get("scan_id"), str):
        raise ValueError("A persisted scan record is required.")

    source_assets = scan.get("assets")
    source_edges = scan.get("dependencies")
    source_findings = scan.get("findings")
    if not all(isinstance(value, list) for value in (source_assets, source_edges, source_findings)):
        raise ValueError("Persisted scan evidence is incomplete.")

    assets: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    backups: list[dict[str, Any]] = []
    for item in source_assets[:5000]:
        if not isinstance(item, dict):
            continue
        observed = _observed(item)
        raw_evidence = item.get("evidence")
        evidence_source = raw_evidence.get("evidence_source") if isinstance(raw_evidence, dict) else None
        assets.append({
            "id": str(item.get("id") or item.get("resource_id") or ""),
            "name": item.get("name"),
            "provider": item.get("provider"),
            "region": item.get("region"),
            "criticality": observed.get("criticality"),
            "owner": observed.get("owner") or observed.get("owner_tag"),
        })

        # Only explicit provider-collected exposure evidence is passed to this agent.
        explicit_exposure = observed.get("exposure_observations")
        if isinstance(explicit_exposure, list):
            for index, exposure in enumerate(explicit_exposure[:100]):
                if isinstance(exposure, dict):
                    observations.append({
                        **exposure,
                        "id": str(exposure.get("id") or f"{item.get('id', 'asset')}-exposure-{index}"),
                        "asset_id": str(item.get("id") or ""),
                        "in_authorized_scope": True,
                        "evidence": exposure.get("evidence") or evidence_source or "authorized persisted scan evidence",
                    })

        asset_type = str(item.get("asset_type") or "").lower()
        if "backup" in asset_type or "recovery" in asset_type or "vault" in asset_type:
            backups.append({
                "id": str(item.get("id") or ""),
                "encrypted": observed.get("encrypted", observed.get("is_encrypted")),
                "retention_days": observed.get("retention_days"),
                "immutable": observed.get("immutable"),
                "restore_tested": observed.get("restore_tested"),
                "measured_rto_minutes": observed.get("measured_rto_minutes"),
                "measured_rpo_minutes": observed.get("measured_rpo_minutes"),
            })

    edges = [
        {
            "id": f"edge-{index}",
            "source_asset_id": str(edge.get("source_asset_id") or ""),
            "target_asset_id": str(edge.get("target_asset_id") or ""),
            "relationship": str(edge.get("relation") or "depends_on"),
        }
        for index, edge in enumerate(source_edges[:10000])
        if isinstance(edge, dict)
    ]
    findings = [
        {
            "id": str(item.get("id") or f"finding-{index}"),
            "severity": item.get("severity"),
            "code": item.get("code"),
            "message": item.get("message"),
        }
        for index, item in enumerate(source_findings[:5000])
        if isinstance(item, dict)
    ]

    # Historical timeline is intentionally not fabricated from a single scan.
    # It will be populated by a separate prior-scan comparison service.
    return {
        "infrastructure": {"assets": assets},
        "exposure": {"observations": observations},
        "historical": {"events": []},
        "risk": {"findings": findings},
        "dependency": {"assets": [{"id": item["id"]} for item in assets if item["id"]], "edges": edges},
        "recovery": {"backups": backups},
    }


def analyze_persisted_scan(scan: dict[str, Any], tenant_id: str | None = None) -> dict[str, Any]:
    """Run all registered deterministic specialists against a persisted scan."""
    tasks = build_scan_tasks(scan)
    workflow = AnalysisWorkflow(build_default_registry())
    outcome = workflow.run(str(tenant_id or scan.get("tenant_id") or "tenant-context"), tasks)
    return {
        "status": "analysis_only",
        "scan_id": scan["scan_id"],
        "scan_status": scan.get("status"),
        "results": [
            {
                "agent": result.agent,
                "summary": result.summary,
                "evidence_refs": list(result.evidence_refs),
                "status": result.status,
                "findings": [
                    {
                        "code": finding.code,
                        "severity": finding.severity,
                        "title": finding.title,
                        "description": finding.description,
                        "evidence_refs": list(finding.evidence_refs),
                        "confidence": finding.confidence,
                        "recommendation": finding.recommendation,
                    }
                    for finding in result.findings
                ],
                "metrics": result.metrics,
            }
            for result in outcome.results
        ],
        "limitations": [
            "Analysis uses only persisted evidence from this scan.",
            "Historical comparison is not yet populated; no missing history is inferred.",
            "Exposure analysis uses only explicit exposure_observations supplied by the collector.",
            "Backup configuration is not proof of a successful restore.",
            "Specialist findings are advisory and require owner validation.",
            "No network scan, remediation, infrastructure mutation, or restore is performed.",
        ],
    }
