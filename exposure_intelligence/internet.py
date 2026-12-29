"""Passive internet-exposure analysis over explicitly authorized evidence.

This module does not scan ports, enumerate third-party targets, or make network
connections. It classifies timestamped evidence supplied by an authorized source.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
from typing import Any, Iterable
from urllib.parse import urlparse


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc).isoformat()
    except ValueError:
        return None


def _public_ip(value: Any) -> bool:
    try:
        return ipaddress.ip_address(str(value)).is_global
    except ValueError:
        return False


def analyze_internet_exposure(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Normalize supplied passive observations and classify public endpoints."""
    assets: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int | None]] = set()

    for raw in records:
        if not isinstance(raw, dict):
            continue
        source = str(raw.get("evidence_source") or "").strip()
        observed_at = _timestamp(raw.get("observed_at"))
        if not source or not observed_at:
            continue

        domain = str(raw.get("domain") or "").strip().lower().rstrip(".") or None
        ip_value = str(raw.get("ip") or "").strip() or None
        port = raw.get("port")
        if port is not None and (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            continue

        url = raw.get("url")
        if url:
            try:
                parsed = urlparse(str(url))
                if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                    continue
                domain = domain or parsed.hostname.lower()
                if port is None:
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
            except ValueError:
                continue

        if not domain and not ip_value:
            continue
        public_ip = _public_ip(ip_value) if ip_value else raw.get("internet_reachable") is True
        key = (domain or "", ip_value or "", port)
        if key in seen:
            continue
        seen.add(key)

        stable_key = "|".join((domain or "", ip_value or "", str(port or "")))
        stable_id = "exposure-" + hashlib.sha256(stable_key.encode("utf-8")).hexdigest()[:24]
        asset_id = raw.get("asset_id")
        if not isinstance(asset_id, str) or not asset_id.strip():
            asset_id = stable_id

        asset = {
            "asset_id": asset_id,
            "domain": domain,
            "ip": ip_value,
            "port": port,
            "service": str(raw.get("service") or "unknown"),
            "public_ip": public_ip,
            "observed_at": observed_at,
            "evidence_source": source,
            "evidence_reference": raw.get("evidence_reference"),
            "confidence": "high" if ip_value and public_ip else "medium",
        }
        assets.append(asset)
        if public_ip:
            findings.append({
                "asset_id": asset_id,
                "severity": "info",
                "code": "INTERNET_REACHABLE_ASSET_OBSERVED",
                "message": (
                    "Internet reachability is an observed condition, not itself "
                    "proof of a vulnerability; validate the service, exposure "
                    "policy and supporting evidence."
                ),
                "evidence": {
                    key: asset[key]
                    for key in (
                        "domain", "ip", "port", "service",
                        "observed_at", "evidence_source",
                    )
                },
            })

    return {
        "asset_count": len(assets),
        "public_endpoint_count": sum(1 for item in assets if item["public_ip"]),
        "assets": assets,
        "findings": findings,
        "collection_mode": "passive_evidence_analysis",
        "limitations": [
            "No active port scan, exploitation, or network probing is performed.",
            "Only supplied, timestamped evidence is evaluated.",
            "Internet reachability is not itself proof of a vulnerability.",
            "Private IPs and missing reachability flags are not treated as public exposure.",
        ],
    }
