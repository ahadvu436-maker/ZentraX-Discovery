from asi_core.agents.common import Finding, records, ref, result

class HistoricalAgent:
    """Summarize supplied historical security events without inferring absent telemetry."""
    name = "historical"

    def analyze(self, payload: dict):
        events = records(payload, "events")
        findings = []
        for index, event in enumerate(events):
            event_ref = ref(event, f"event-{index}")
            if not event.get("timestamp"):
                findings.append(Finding("HISTORY_TIMESTAMP_MISSING", "low", "Historical event has no timestamp",
                    "Chronology cannot be validated from the supplied record.", (event_ref,), "high"))
            if not event.get("source"):
                findings.append(Finding("HISTORY_SOURCE_MISSING", "low", "Historical event source is missing",
                    "The event source is not identified; corroboration is limited.", (event_ref,), "high"))
            status = str(event.get("status", "unknown")).lower()
            severity = str(event.get("severity", "info")).lower()
            if status in {"confirmed", "active", "investigating"} and severity in {"critical", "high"}:
                findings.append(Finding("HISTORY_HIGH_PRIORITY_EVENT", severity, "High-priority historical event",
                    "The supplied event is marked as confirmed/active/investigating and high/critical; validate with incident owners.",
                    (event_ref,), "medium", "Correlate with authoritative logs, establish timeline, and follow incident response procedures."))
        return result(self.name, f"Reviewed {len(events)} supplied historical events; missing telemetry is not treated as evidence of no incident.", findings,
                      metrics={"events_reviewed": len(events)})
