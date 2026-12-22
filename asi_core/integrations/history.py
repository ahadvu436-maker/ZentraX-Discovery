"""Evidence-bounded comparison between two persisted scans in the same scope."""
from __future__ import annotations

from typing import Any


def _asset_key(asset: dict[str, Any]) -> str:
    return "|".join(
        str(asset.get(field) or "")
        for field in ("provider", "resource_id")
    )


def _asset_index(scan: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    by_key: dict[str, dict[str, Any]] = {}
    id_to_key: dict[str, str] = {}
    for asset in scan.get("assets", []):
        if not isinstance(asset, dict):
            continue
        key = _asset_key(asset)
        if not key.strip("|"):
            continue
        by_key[key] = asset
        if asset.get("id"):
            id_to_key[str(asset["id"])] = key
    return by_key, id_to_key


def _finding_index(scan: dict[str, Any], id_to_key: dict[str, str]) -> dict[tuple[str, str], dict[str, Any]]:
    result: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in scan.get("findings", []):
        if not isinstance(finding, dict) or not finding.get("code"):
            continue
        asset_key = id_to_key.get(str(finding.get("asset_id") or ""), "scan")
        result[(asset_key, str(finding["code"]))] = finding
    return result


def compare_scans(current: dict[str, Any], previous: dict[str, Any] | None) -> dict[str, Any]:
    """Compare a scan only with a prior scan selected by tenant/scope-bound storage."""
    if not isinstance(current, dict) or not current.get("scan_id"):
        raise ValueError("current persisted scan is required")
    if previous is None:
        return {
            "baseline_scan_id": None,
            "events": [],
            "limitations": ["No earlier completed scan exists for this authorization and exact scope."],
        }
    if not isinstance(previous, dict) or previous.get("scan_id") == current.get("scan_id"):
        raise ValueError("a distinct prior scan is required")
    if current.get("authorization_reference") != previous.get("authorization_reference"):
        raise ValueError("historical comparison requires the same authorization reference")
    if current.get("scope") != previous.get("scope"):
        raise ValueError("historical comparison requires the exact same scope")

    current_assets, current_ids = _asset_index(current)
    previous_assets, previous_ids = _asset_index(previous)
    current_findings = _finding_index(current, current_ids)
    previous_findings = _finding_index(previous, previous_ids)
    timestamp = current.get("completed_at") or current.get("created_at")
    if not timestamp:
        raise ValueError("current scan has no reliable comparison timestamp")

    events: list[dict[str, Any]] = []

    for key in sorted(current_assets.keys() - previous_assets.keys()):
        asset = current_assets[key]
        events.append({
            "id": f"asset-added:{key}",
            "timestamp": timestamp,
            "source": "persisted_scan_comparison",
            "status": "observed",
            "severity": "info",
            "event_type": "asset_added",
            "summary": "Asset is present in the current scan but absent from the prior same-scope scan.",
            "asset_reference": key,
        })

    # A partial collection cannot prove an asset disappeared.
    if current.get("status") == "succeeded" and previous.get("status") == "succeeded":
        for key in sorted(previous_assets.keys() - current_assets.keys()):
            events.append({
                "id": f"asset-removed:{key}",
                "timestamp": timestamp,
                "source": "persisted_scan_comparison",
                "status": "observed",
                "severity": "medium",
                "event_type": "asset_absent",
                "summary": "Asset was present in the prior scan and absent from this complete same-scope scan.",
                "asset_reference": key,
            })

    for key in sorted(current_findings.keys() - previous_findings.keys()):
        finding = current_findings[key]
        events.append({
            "id": f"finding-new:{key[0]}:{key[1]}",
            "timestamp": timestamp,
            "source": "persisted_scan_comparison",
            "status": "observed",
            "severity": str(finding.get("severity") or "info").lower(),
            "event_type": "finding_new",
            "summary": str(finding.get("message") or finding.get("code")),
            "finding_code": key[1],
            "asset_reference": key[0],
        })

    for key in sorted(current_findings.keys() & previous_findings.keys()):
        old = str(previous_findings[key].get("severity") or "unknown").lower()
        new = str(current_findings[key].get("severity") or "unknown").lower()
        if old != new:
            finding = current_findings[key]
            events.append({
                "id": f"finding-severity:{key[0]}:{key[1]}",
                "timestamp": timestamp,
                "source": "persisted_scan_comparison",
                "status": "observed",
                "severity": new if new in {"critical", "high", "medium", "low", "info"} else "info",
                "event_type": "finding_severity_changed",
                "summary": f"Finding severity changed from {old} to {new}.",
                "finding_code": key[1],
                "asset_reference": key[0],
            })

    # A partial scan cannot prove that an earlier finding was remediated.
    if current.get("status") == "succeeded" and previous.get("status") == "succeeded":
        for key in sorted(previous_findings.keys() - current_findings.keys()):
            finding = previous_findings[key]
            events.append({
                "id": f"finding-absent:{key[0]}:{key[1]}",
                "timestamp": timestamp,
                "source": "persisted_scan_comparison",
                "status": "observed",
                "severity": "info",
                "event_type": "finding_absent",
                "summary": f"Finding {key[1]} was present previously and absent from this complete scan; remediation is not confirmed.",
                "finding_code": key[1],
                "asset_reference": key[0],
            })

    events.sort(key=lambda item: (item["timestamp"], item["id"]))
    return {
        "baseline_scan_id": previous["scan_id"],
        "events": events[:10000],
        "limitations": [
            "Comparison is limited to the immediately preceding completed scan with the same authorization reference and exact scope.",
            "Asset absence and finding absence are reported only when both scans completed successfully.",
            "A finding absent from a later scan is not proof of remediation.",
            "Changes outside collected fields cannot be detected.",
        ],
    }
