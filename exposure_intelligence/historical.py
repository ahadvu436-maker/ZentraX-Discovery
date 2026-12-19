"""Evidence-backed historical exposure timelines; never infer unseen history."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable


def _parse(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return result.astimezone(timezone.utc) if result.tzinfo else None
    except ValueError:
        return None


def build_exposure_timeline(observations: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Group observed asset states and calculate durations only between evidence."""
    grouped: dict[str, list[tuple[datetime, dict[str, Any]]]] = {}
    rejected = 0
    for row in observations:
        if not isinstance(row, dict):
            rejected += 1
            continue
        asset_id = row.get("asset_id")
        observed_at = _parse(row.get("observed_at"))
        source = row.get("evidence_source")
        if not isinstance(asset_id, str) or not asset_id.strip() or observed_at is None or not isinstance(source, str) or not source.strip():
            rejected += 1
            continue
        grouped.setdefault(asset_id, []).append((observed_at, row))
    timelines = []
    for asset_id, entries in sorted(grouped.items()):
        entries.sort(key=lambda pair: pair[0])
        states = []
        for stamp, row in entries:
            state = str(row.get("exposure_state") or "unknown").lower()
            if state not in {"exposed", "not_exposed", "unknown"}:
                state = "unknown"
            states.append({
                "observed_at": stamp.isoformat(),
                "exposure_state": state,
                "evidence_source": row["evidence_source"],
                "evidence_reference": row.get("evidence_reference"),
                "confidence": row.get("confidence", "unrated"),
            })
        exposed = [stamp for stamp, row in entries if str(row.get("exposure_state", "")).lower() == "exposed"]
        first_seen = entries[0][0]
        last_seen = entries[-1][0]
        exposed_stamps = [stamp for stamp, row in entries if str(row.get("exposure_state", "")).lower() == "exposed"]
        exposed_duration = None
        if len(exposed_stamps) >= 2:
            # This is the span between exposed observations, not proof of continuous exposure.
            exposed_duration = int((exposed_stamps[-1] - exposed_stamps[0]).total_seconds())
        timelines.append({
            "asset_id": asset_id,
            "first_observed_at": first_seen.isoformat(),
            "last_observed_at": last_seen.isoformat(),
            "observation_count": len(entries),
            "current_observed_state": states[-1]["exposure_state"],
            "exposed_observation_count": len(exposed),
            "exposed_observation_span_seconds": exposed_duration,
            "continuous_exposure_proven": False,
            "history": states,
            "history_boundary": "bounded_by_available_evidence",
        })
    return {
        "asset_count": len(timelines),
        "timelines": timelines,
        "rejected_observation_count": rejected,
        "method": "evidence_timestamp_correlation",
        "limitations": [
            "First observed is not the asset creation date.",
            "A span between exposed observations does not prove continuous exposure between them.",
            "Unknown periods remain unknown; no missing history is interpolated.",
            "Only customer-provided or explicitly attributed source evidence is represented.",
        ],
    }
