# Exposure Intelligence services

## Internet Exposure Discovery

API: `POST /api/v1/exposure/internet/analyze`

Requires an authenticated tenant identity with `scan:create` permission and an authorization reference. The endpoint analyzes supplied, timestamped passive evidence such as DNS, CMDB, certificate, or approved asset-inventory records. It does not perform port scans, active probing, exploitation, or third-party enumeration.

Each accepted record must include `evidence_source` and timezone-aware `observed_at`, plus a domain or IP. Optional fields include `asset_id`, `port`, `service`, `url`, and `evidence_reference`. A public endpoint observation is informational, not a vulnerability verdict.

## Historical Exposure Intelligence

API: `POST /api/v1/exposure/historical/analyze`

Requires the same authenticated `scan:create` permission and authorization reference. It correlates supplied historical observations by stable `asset_id`, timestamp, exposure state, and evidence source. It reports first/last observed, observation counts, state history, and the span between exposed observations.

Important interpretation rules:
- First observed is not the asset creation date.
- A span between exposed observations does not prove uninterrupted exposure.
- Missing periods remain unknown; the service does not interpolate or fabricate history.
- Evidence references and source attribution should be retained by the upstream collector/customer.

## Current implementation boundary

These API routes analyze the evidence batch submitted with each request. They do not yet persist a tenant-scoped historical observation ledger, schedule recurring collection, or connect a passive DNS/certificate-transparency provider. Those are separate integration steps; no long-term history is claimed until durable storage and collection are implemented and validated.
