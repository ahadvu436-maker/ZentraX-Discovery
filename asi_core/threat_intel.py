"""Tenant-supplied threat-indicator matching; offline and analysis-only."""
from __future__ import annotations
import hashlib
import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

_MAX_INDICATORS = 5000
_MAX_EVENTS = 5000
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,63}$")

@dataclass(frozen=True)
class ThreatIntelReport:
    status: str
    indicators_reviewed: int
    events_reviewed: int
    matches: tuple[dict[str, Any], ...]
    limitations: tuple[str, ...]
    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "indicators_reviewed": self.indicators_reviewed,
                "events_reviewed": self.events_reviewed, "matches": [dict(x) for x in self.matches],
                "limitations": list(self.limitations)}

class ThreatIntelligenceMatcher:
    """Match normalized IOC indicators against already-authorized event evidence.

    Feed retrieval, signature verification and tenant authorization belong to
    the upstream ingestion service. No external URLs are fetched here.
    """
    _FIELDS = {"ipv4": "ip", "ipv6": "ip", "domain": "domain", "url": "url", "sha256": "file_sha256"}
    def _normalize(self, kind: str, value: str) -> str:
        if kind in {"ipv4", "ipv6"}:
            parsed = ipaddress.ip_address(value)
            if parsed.version != (4 if kind == "ipv4" else 6):
                raise ValueError("indicator IP version does not match its type")
            return str(parsed)
        if kind == "domain":
            candidate = value.rstrip(".").lower()
            if not _DOMAIN_RE.fullmatch(candidate):
                raise ValueError("invalid domain indicator")
            return candidate
        if kind == "url":
            parsed = urlsplit(value)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
                raise ValueError("URL indicators must be absolute HTTP(S) URLs without credentials")
            if len(value) > 2048:
                raise ValueError("URL indicator is too long")
            return value
        if kind == "sha256":
            candidate = value.lower()
            if not re.fullmatch(r"[a-f0-9]{64}", candidate):
                raise ValueError("SHA-256 indicator must contain exactly 64 hexadecimal characters")
            return candidate
        raise ValueError("unsupported indicator type")

    def analyze(self, *, indicators: list[dict[str, Any]], events: list[dict[str, Any]]) -> ThreatIntelReport:
        if not isinstance(indicators, list) or len(indicators) > _MAX_INDICATORS:
            raise ValueError("indicators must be a list of at most 5000 records")
        if not isinstance(events, list) or len(events) > _MAX_EVENTS:
            raise ValueError("events must be a list of at most 5000 records")
        normalized: dict[tuple[str, str], dict[str, Any]] = {}
        for item in indicators:
            if not isinstance(item, dict): raise ValueError("each indicator must be an object")
            kind, value = item.get("type"), item.get("value")
            if not isinstance(kind, str) or not isinstance(value, str) or not value.strip():
                raise ValueError("each indicator requires type and value strings")
            canonical = self._normalize(kind, value.strip())
            key = (kind, canonical)
            normalized[key] = {"type": kind, "value": canonical,
                "source": str(item.get("source") or "unspecified")[:200],
                "confidence": str(item.get("confidence") or "unknown")[:40],
                "evidence_ref": str(item.get("evidence_ref") or "")[:500]}
        matches = []
        for event in events:
            if not isinstance(event, dict): raise ValueError("each event must be an object")
            event_id = event.get("event_id")
            if not isinstance(event_id, str) or not event_id.strip() or len(event_id) > 500:
                raise ValueError("each event requires a bounded event_id")
            for kind, field in self._FIELDS.items():
                raw = event.get(field)
                candidates = raw if isinstance(raw, list) else [raw]
                for candidate in candidates:
                    if not isinstance(candidate, str): continue
                    try: canonical = self._normalize(kind, candidate)
                    except ValueError: continue
                    indicator = normalized.get((kind, canonical))
                    if indicator is not None:
                        matches.append({"event_id": event_id, "indicator_type": kind,
                            "indicator": canonical, "indicator_source": indicator["source"],
                            "indicator_confidence": indicator["confidence"],
                            "indicator_evidence_ref": indicator["evidence_ref"],
                            "event_evidence_ref": str(event.get("evidence_ref") or "")[:500],
                            "classification": "threat_intel_match_requires_validation",
                            "severity": "review", "explanation": f"Event field '{field}' exactly matched a supplied {kind} indicator."})
        matches.sort(key=lambda m:(m["event_id"],m["indicator_type"],m["indicator"]))
        return ThreatIntelReport("analysis_only", len(normalized), len(events), tuple(matches), (
            "Indicators are supplied by the caller; this module does not fetch or refresh threat feeds.",
            "Feed authenticity, signature verification, source reputation and tenant authorization must be enforced upstream.",
            "An exact IOC match is a triage signal, not proof of compromise or attribution.",
            "No network requests, DNS lookups, scanning, blocking or remediation are performed.",
            "Only explicit event fields are matched; missing or transformed observables can be missed.",
        ))
