# Exposure Intelligence services

## Internet Exposure Discovery

API: `POST /api/v1/exposure/internet/analyze`

Requires an authenticated tenant identity with `scan:create` permission, PostgreSQL mode, and a registered, currently valid authorization record for the tenant, provider, and exact requested scope. The request carries `authorization_reference`, `provider` (`aws`, `azure`, or `gcp`), `scope` (exact provider scope identifiers), and `records`.

The endpoint analyzes supplied, timestamped passive evidence such as DNS, CMDB, certificate, or approved asset-inventory records. It does not perform port scans, active probing, exploitation, or third-party enumeration.

Each accepted record must include `evidence_source` and timezone-aware `observed_at`, plus a domain or IP. Optional fields include `asset_id`, `port`, `service`, `url`, and `evidence_reference`. A public endpoint observation is informational, not a vulnerability verdict. If `asset_id` is omitted, a stable identifier is derived from the endpoint tuple.

Accepted normalized observations are persisted in `exposure_observations`, protected by forced PostgreSQL row-level security. Duplicate evidence payloads are idempotently ignored by tenant-scoped evidence hash.

## Historical Exposure Intelligence

API: `POST /api/v1/exposure/historical/analyze`

Requires the same authenticated `scan:create` permission, PostgreSQL mode, and registered tenant/provider/scope authorization. New observations are appended to the durable ledger, then the timeline is calculated from persisted evidence for the supplied asset IDs. Repeated submissions do not duplicate identical evidence.

It reports first/last observed, observation counts, state history, and the span between exposed observations.

Important interpretation rules:
- First observed is not the asset creation date.
- A span between exposed observations does not prove uninterrupted exposure.
- Missing periods remain unknown; the service does not interpolate or fabricate history.
- Evidence references and source attribution should be retained by the upstream collector/customer.
- Durable history is limited to evidence successfully submitted and retained; recurring collection is not yet scheduled automatically.

## Current implementation boundary

The ledger and tenant RLS migration are implemented, and API routes now require the existing registered cloud authorization registry. This is durable evidence ingestion, not yet a passive DNS/certificate-transparency provider integration or scheduled collector. Provider-scope binding at individual-record level, retention/erasure policy automation, ledger integrity verification, and live PostgreSQL multi-tenant validation remain required before production use.
