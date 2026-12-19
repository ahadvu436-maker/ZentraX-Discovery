from asi_core.agents.common import Finding, records, ref, result

class ExposureAgent:
    """Classify supplied exposure observations; does not scan or probe targets."""
    name = "exposure"

    def analyze(self, payload: dict):
        observations = records(payload, "observations")
        findings = []
        for index, item in enumerate(observations):
            item_ref = ref(item, f"observation-{index}")
            if item.get("in_authorized_scope") is not True:
                findings.append(Finding("EXPOSURE_SCOPE_UNCONFIRMED", "info", "Exposure scope is unconfirmed",
                    "The supplied observation is not marked as within an authorized scope; it is excluded from risk conclusions.",
                    (item_ref,), "high"))
                continue
            evidence = item.get("evidence")
            if not isinstance(evidence, str) or not evidence.strip():
                findings.append(Finding("EXPOSURE_EVIDENCE_MISSING", "info", "Exposure observation lacks evidence",
                    "A reachability or exposure claim cannot be validated without source evidence.", (item_ref,), "high"))
                continue
            kind = str(item.get("exposure_type", "unknown")).lower()
            severity = "high" if kind in {"public_admin", "public_storage", "unrestricted_management"} else "medium"
            findings.append(Finding("EXPOSURE_REVIEW_REQUIRED", severity, "Authorized exposure requires owner review",
                f"Evidence describes exposure type '{kind}'. This is not, by itself, proof of a vulnerability.",
                (item_ref,), "medium", "Verify business need, access controls, and owner-approved remediation options."))
        return result(self.name, f"Reviewed {len(observations)} supplied observations; no network requests were made.", findings,
                      metrics={"observations_reviewed": len(observations), "network_actions": 0})
