"""Deterministic incident correlation over caller-authorized evidence.

This module groups supplied signals into reviewable incident hypotheses. It does
not retrieve tenant data, verify source authenticity, or execute response actions.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

_MAX_SIGNALS = 5000
_MAX_TEXT = 500
_SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > _MAX_TEXT:
        raise ValueError(f"{field} must be a non-empty string of at most {_MAX_TEXT} characters")
    return value.strip()


def _timestamp(value: Any) -> datetime:
    value = _text(value, "observed_at")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("observed_at must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("observed_at must include a timezone offset")
    return parsed.astimezone(timezone.utc)


class IncidentCorrelationEngine:
    """Correlate signals only when they share an explicit tenant-supplied scope.

    Correlation is a prioritization hypothesis, not proof that events share an
    attacker, root cause, or causal relationship.
    """

    def correlate(self, signals: list[dict[str, Any]], *, window_seconds: int = 3600) -> dict[str, Any]:
        if not isinstance(signals, list) or len(signals) > _MAX_SIGNALS:
            raise ValueError(f"signals must be a list with at most {_MAX_SIGNALS} items")
        if not isinstance(window_seconds, int) or isinstance(window_seconds, bool) or not 1 <= window_seconds <= 604800:
            raise ValueError("window_seconds must be between 1 and 604800")

        normalized: list[dict[str, Any]] = []
        for index, signal in enumerate(signals):
            if not isinstance(signal, dict):
                raise ValueError(f"signal {index} must be an object")
            signal_id = _text(signal.get("signal_id"), "signal_id")
            scope_id = _text(signal.get("scope_id"), "scope_id")
            category = _text(signal.get("category"), "category")
            severity = _text(signal.get("severity"), "severity").lower()
            if severity not in _SEVERITY:
                raise ValueError("severity must be critical, high, medium, low, or info")
            observed = _timestamp(signal.get("observed_at"))
            refs = signal.get("evidence_refs")
            if not isinstance(refs, list) or not refs or len(refs) > 50:
                raise ValueError("each signal requires 1..50 evidence_refs")
            clean_refs = sorted({_text(ref, "evidence_ref") for ref in refs})
            normalized.append({
                "signal_id": signal_id, "scope_id": scope_id, "category": category,
                "severity": severity, "observed_at": observed, "evidence_refs": clean_refs,
                "source": _text(signal.get("source", "unspecified"), "source"),
                "summary": _text(signal.get("summary", category), "summary"),
                "confidence": _text(signal.get("confidence", "unknown"), "confidence"),
            })

        ids = [item["signal_id"] for item in normalized]
        if len(set(ids)) != len(ids):
            raise ValueError("signal_id values must be unique")

        by_scope: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in normalized:
            by_scope[item["scope_id"]].append(item)

        incidents: list[dict[str, Any]] = []
        for scope_id, scoped in sorted(by_scope.items()):
            scoped.sort(key=lambda item: (item["observed_at"], item["signal_id"]))
            windows: list[list[dict[str, Any]]] = []
            for item in scoped:
                if not windows or (item["observed_at"] - windows[-1][-1]["observed_at"]).total_seconds() > window_seconds:
                    windows.append([item])
                else:
                    windows[-1].append(item)
            for group in windows:
                severities = [item["severity"] for item in group]
                highest = max(severities, key=lambda value: _SEVERITY[value])
                refs = sorted({ref for item in group for ref in item["evidence_refs"]})
                incidents.append({
                    "incident_id": f"hypothesis-{len(incidents) + 1}",
                    "scope_id": scope_id,
                    "status": "correlation_hypothesis_requires_investigation",
                    "severity": highest,
                    "signal_count": len(group),
                    "categories": sorted({item["category"] for item in group}),
                    "signal_ids": [item["signal_id"] for item in group],
                    "evidence_refs": refs,
                    "timeline": [{
                        "signal_id": item["signal_id"],
                        "observed_at": item["observed_at"].isoformat(),
                        "category": item["category"],
                        "severity": item["severity"],
                        "source": item["source"],
                        "summary": item["summary"],
                        "confidence": item["confidence"],
                        "evidence_refs": item["evidence_refs"],
                    } for item in group],
                    "explanation": (
                        "Signals share the same explicit scope and fall within the configured time window. "
                        "This supports prioritizing joint review but does not establish causality or a common actor."
                    ),
                    "confidence": "low" if len(group) < 2 else "review_only",
                })

        incidents.sort(key=lambda item: (
            -_SEVERITY[item["severity"]],
            item["timeline"][0]["observed_at"],
            item["scope_id"],
        ))
        return {
            "status": "analysis_only",
            "signals_reviewed": len(normalized),
            "incidents": incidents,
            "limitations": [
                "Only caller-supplied signals are analyzed; tenant authorization and evidence ownership must be enforced upstream.",
                "Shared scope and time proximity do not prove causality, common attribution, or compromise.",
                "Source authenticity, event integrity, clock accuracy, and evidence freshness are not verified by this module.",
                "A correlation hypothesis requires human investigation before incident declaration or response.",
                "No telemetry collection, network access, cloud changes, containment, failover, or recovery actions are performed.",
            ],
        }
