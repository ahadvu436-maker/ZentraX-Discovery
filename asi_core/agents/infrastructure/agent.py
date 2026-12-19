from asi_core.agents.common import Finding, records, ref, result

class InfrastructureAgent:
    """Analyze a supplied asset inventory; performs no network discovery."""
    name = "infrastructure"

    def analyze(self, payload: dict):
        assets = records(payload, "assets")
        findings = []
        seen = set()
        for index, asset in enumerate(assets):
            asset_ref = ref(asset, f"asset-index-{index}")
            asset_id = asset.get("id")
            if not asset_id:
                findings.append(Finding("INFRA_MISSING_ID", "medium", "Asset has no stable identifier",
                    "Inventory record cannot be reliably correlated across scans.", (asset_ref,), "high"))
            elif asset_id in seen:
                findings.append(Finding("INFRA_DUPLICATE_ID", "medium", "Duplicate asset identifier",
                    "More than one inventory record uses the same identifier.", (asset_ref,), "high"))
            else:
                seen.add(asset_id)
            if not asset.get("name"):
                findings.append(Finding("INFRA_MISSING_NAME", "low", "Asset name is missing",
                    "The record has no human-readable asset name.", (asset_ref,), "high"))
            if not asset.get("provider") or not asset.get("region"):
                findings.append(Finding("INFRA_LOCATION_UNKNOWN", "low", "Asset ownership or location is incomplete",
                    "Provider and region metadata are needed for reliable ownership and residency review.", (asset_ref,), "high"))
            if str(asset.get("criticality", "")).lower() in {"critical", "high"} and not asset.get("owner"):
                findings.append(Finding("INFRA_CRITICAL_OWNER_MISSING", "medium", "Critical asset has no owner",
                    "No accountable owner was supplied for a high-criticality asset.", (asset_ref,), "medium"))
        return result(self.name, f"Validated {len(assets)} supplied inventory records; {len(findings)} evidence-based inventory gaps identified.", findings,
                      metrics={"assets_reviewed": len(assets), "findings": len(findings)})
