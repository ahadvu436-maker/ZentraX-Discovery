from asi_core.agents.common import Finding, records, ref, result

_SEVERITY = {"critical": 10, "high": 7, "medium": 4, "low": 1, "info": 0}

class RiskAgent:
    """Deterministic triage of supplied findings; not a compliance certification."""
    name = "risk"

    def analyze(self, payload: dict):
        source = records(payload, "findings")
        findings = []
        total = 0
        for index, item in enumerate(source):
            item_ref = ref(item, f"finding-{index}")
            severity = str(item.get("severity", "unknown")).lower()
            if severity not in _SEVERITY:
                findings.append(Finding("RISK_SEVERITY_UNKNOWN", "info", "Finding severity is unverified",
                    "The supplied severity is missing or unsupported; no numeric score was assigned.", (item_ref,), "high"))
                continue
            score = _SEVERITY[severity]
            total += score
            if score >= 4:
                findings.append(Finding("RISK_TRIAGE", severity, "Finding requires risk-owner triage",
                    f"Supplied severity '{severity}' maps to a triage weight of {score}/10. This is a prioritization aid, not a calibrated probability.",
                    (item_ref,), "medium", "Validate impact, likelihood, exposure, compensating controls, and business context."))
        average = round(total / max(len(source), 1), 2)
        return result(self.name, f"Triaged {len(source)} supplied findings; weighted average severity indicator {average}/10 (not a risk probability).",
                      findings, metrics={"findings_reviewed": len(source), "weighted_average_severity_indicator": average})
