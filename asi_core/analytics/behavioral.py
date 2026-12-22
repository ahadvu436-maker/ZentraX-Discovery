"""Explainable, deterministic behavioral deviation analysis over authorized events.

This module is offline-only: it does not collect telemetry or label anomalies as attacks.
"""
from __future__ import annotations
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

@dataclass(frozen=True)
class BehavioralReport:
    status: str
    events_reviewed: int
    anomalies: tuple[dict[str, Any], ...]
    limitations: tuple[str, ...]
    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "events_reviewed": self.events_reviewed,
                "anomalies": [dict(x) for x in self.anomalies], "limitations": list(self.limitations)}

class BehavioralAnalytics:
    """Compare a current window with an explicit historical baseline.

    Events must already be tenant-filtered and authorized by the caller. A
    deviation is a review signal, never proof of malicious activity.
    """
    def analyze(self, *, baseline: list[dict[str, Any]], current: list[dict[str, Any]],
                min_baseline_events: int = 5, multiplier: float = 3.0) -> BehavioralReport:
        if not isinstance(baseline, list) or not isinstance(current, list):
            raise ValueError("baseline and current must be lists")
        if len(baseline) > 50000 or len(current) > 5000:
            raise ValueError("behavioral analysis input exceeds the configured limit")
        if not isinstance(min_baseline_events, int) or not 2 <= min_baseline_events <= 1000:
            raise ValueError("min_baseline_events must be between 2 and 1000")
        if not isinstance(multiplier, (int, float)) or isinstance(multiplier, bool) or not 1.0 <= multiplier <= 100.0:
            raise ValueError("multiplier must be between 1 and 100")
        def key(event: dict[str, Any]) -> tuple[str, str]:
            if not isinstance(event, dict):
                raise ValueError("each event must be an object")
            actor, action = event.get("actor_id"), event.get("action")
            if not isinstance(actor, str) or not actor.strip() or len(actor) > 256:
                raise ValueError("each event requires a bounded actor_id")
            if not isinstance(action, str) or not action.strip() or len(action) > 256:
                raise ValueError("each event requires a bounded action")
            return actor.strip(), action.strip()
        base_counts: dict[str, Counter[str]] = defaultdict(Counter)
        for event in baseline:
            actor, action = key(event); base_counts[actor][action] += 1
        current_counts: Counter[tuple[str, str]] = Counter(key(event) for event in current)
        anomalies: list[dict[str, Any]] = []
        for (actor, action), observed in sorted(current_counts.items()):
            history = base_counts.get(actor, Counter())
            total = sum(history.values())
            if total < min_baseline_events:
                continue
            expected = history[action]
            # Laplace smoothing avoids division by zero and makes the rule explicit.
            rate = (expected + 1) / (total + max(1, len(history)))
            expected_count = rate * total
            threshold = max(2, expected_count * float(multiplier))
            if observed > threshold and expected == 0 or (expected > 0 and observed > threshold):
                anomalies.append({"actor_id": actor, "action": action,
                    "observed_count": observed, "baseline_count": expected,
                    "baseline_total": total, "expected_count": round(expected_count, 3),
                    "threshold": round(threshold, 3), "severity": "review",
                    "explanation": "Current-window action count exceeded the configured historical baseline threshold.",
                    "confidence": "low", "classification": "behavioral_deviation_not_confirmed_threat"})
        return BehavioralReport("analysis_only", len(current), tuple(anomalies), (
            "Caller must enforce tenant isolation, authorization and time-window selection.",
            "Small or unrepresentative baselines can produce false positives or miss threats.",
            "A deviation is not proof of compromise; human investigation is required.",
            "This module does not execute response actions or fetch external threat intelligence.",
        ))
