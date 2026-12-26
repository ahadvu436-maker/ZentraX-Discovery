"""Bridge persisted ZentraX Discovery scans into the ZX-ASI specialist workflow.

Only tenant-scoped, already-persisted scan evidence is accepted. This module never
starts scans, calls cloud APIs, changes infrastructure, or initiates recovery.
"""
from __future__ import annotations

from typing import Any
from dataclasses import asdict
import json

from asi_core.integrations.history import compare_scans
from asi_core.agents.defaults import build_default_registry
from asi_core.orchestration.workflow import AnalysisWorkflow
from asi_core.analytics.attack_paths import AttackPathSimulator


def _observed(asset: dict[str, Any]) -> dict[str, Any]:
    evidence = asset.get("evidence")
    if not isinstance(evidence, dict):
        return {}
    observed = evidence.get("observed")
    return observed if isinstance(observed, dict) else {}


def build_scan_tasks(scan: dict[str, Any], previous_scan: dict[str, Any] | None = None) -> dict[str, dict[str, Any]]:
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
    authorization_reference = scan.get("authorization_reference")
    has_authorized_scope = bool(authorization_reference and isinstance(scan.get("scope"), dict))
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
            "evidence_ref": evidence_source if isinstance(evidence_source, str) else None,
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
                        "in_authorized_scope": has_authorized_scope and exposure.get("in_authorized_scope", True) is True,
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
            "asset_id": str(item.get("asset_id") or ""),
            "severity": item.get("severity"),
            "code": item.get("code"),
            "message": item.get("message"),
            "evidence": item.get("evidence") if isinstance(item.get("evidence"), dict) else {},
        }
        for index, item in enumerate(source_findings[:5000])
        if isinstance(item, dict)
    ]

    # Promote persisted provider-derived ingress findings into exposure observations.
    for finding in findings:
        if finding.get("code") in {"PUBLIC_ADMIN_PORT_EXPOSED", "PUBLIC_INGRESS_CIDR", "PUBLICLY_ACCESSIBLE_ASSET"}:
            observations.append({
                "id": f"finding-exposure-{finding['id']}",
                "asset_id": finding.get("asset_id") or "",
                "exposure_type": "public_admin" if finding.get("code") == "PUBLIC_ADMIN_PORT_EXPOSED" else "public_ingress",
                "in_authorized_scope": has_authorized_scope,
                "evidence": json.dumps(finding.get("evidence") or {}, sort_keys=True, default=str),
                "authorization_reference": authorization_reference,
            })

    backup_analysis = scan.get("backup_analysis")
    backup_findings = backup_analysis.get("findings", []) if isinstance(backup_analysis, dict) else []
    if not isinstance(backup_findings, list):
        backup_findings = []
    historical = compare_scans(scan, previous_scan)

    # Only compare with a prior successful scan under the same authorization and exact scope.
    return {
        "infrastructure": {"assets": assets},
        "exposure": {"observations": observations},
        "historical": {"events": historical["events"]},
        "risk": {"findings": findings},
        "dependency": {"assets": [{"id": item["id"]} for item in assets if item["id"]], "edges": edges},
        "recovery": {"backups": backups, "findings": backup_findings[:1000]},
    }


def analyze_persisted_scan(scan: dict[str, Any], tenant_id: str | None = None, previous_scan: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run all registered deterministic specialists against a persisted scan."""
    tasks = build_scan_tasks(scan, previous_scan=previous_scan)
    historical = compare_scans(scan, previous_scan)
    workflow = AnalysisWorkflow(build_default_registry())
    outcome = workflow.run(str(tenant_id or scan.get("tenant_id") or "tenant-context"), tasks)
    authorized_exposure_evidence = {
        item.get("asset_id"): item.get("evidence")
        for item in tasks["exposure"]["observations"]
        if item.get("asset_id")
        and item.get("in_authorized_scope") is True
        and str(item.get("exposure_type", "")).lower()
        in {"public_admin", "public_storage", "unrestricted_management", "public_ingress"}
        and isinstance(item.get("evidence"), str)
        and item.get("evidence").strip()
    }
    authorized_exposed_assets = set(authorized_exposure_evidence)
    graph_nodes_by_id: dict[str, dict[str, Any]] = {}
    for item in tasks["infrastructure"]["assets"]:
        asset_id = item.get("id")
        if not asset_id or asset_id in graph_nodes_by_id:
            continue
        graph_nodes_by_id[asset_id] = {
            "id": asset_id,
            "internet_exposed": asset_id in authorized_exposed_assets,
            "critical_asset": str(item.get("criticality") or "").lower() == "critical",
            "evidence_ref": item.get("evidence_ref"),
            "evidence_refs": [
                value for value in (
                    item.get("evidence_ref"),
                    authorized_exposure_evidence.get(asset_id),
                ) if isinstance(value, str) and value.strip()
            ],
        }
    graph_node_ids = set(graph_nodes_by_id)
    raw_graph_edges = tasks["dependency"]["edges"]
    graph_edges = [
        {"source": edge["source_asset_id"], "target": edge["target_asset_id"]}
        for edge in raw_graph_edges
        if edge.get("source_asset_id") in graph_node_ids
        and edge.get("target_asset_id") in graph_node_ids
    ]
    attack_paths = AttackPathSimulator().simulate(
        nodes=list(graph_nodes_by_id.values()), edges=graph_edges
    ).as_dict()
    excluded_edges = len(raw_graph_edges) - len(graph_edges)
    if excluded_edges:
        attack_paths["limitations"].append(
            f"{excluded_edges} dependency edges with missing or duplicate inventory endpoints were excluded from path analysis."
        )
    return {
        "status": "analysis_only",
        "analysis_completeness": "partial" if outcome.errors else "complete",
        "attack_path_analysis": attack_paths,
        "scan_id": scan["scan_id"],
        "scan_status": scan.get("status"),
        "historical_comparison": historical,
        "specialist_errors": [asdict(item) for item in outcome.errors],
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
            "Historical comparison uses the nearest prior successful scan with the same authorization reference and exact scope; without one, no history is inferred.",
            "Exposure analysis uses explicit collector observations and evidence-backed public-ingress findings from the persisted scan.",
            "Backup configuration is not proof of a successful restore.",
            "Specialist findings are advisory and require owner validation.",
            "No network scan, remediation, infrastructure mutation, or restore is performed.",
        ],
    }
