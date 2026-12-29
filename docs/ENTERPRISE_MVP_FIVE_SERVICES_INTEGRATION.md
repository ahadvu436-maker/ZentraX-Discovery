# Enterprise Pilot MVP — Five-Service Integration Register

Status: baseline audit recorded on 2026-12-29. This document is a work register, not a claim that the services have passed end-to-end acceptance.

## Current repository baseline (main)

The README describes these existing capabilities:
- AWS, Azure and GCP read-only collector adapters with explicit scope validation.
- Customer-approved grants and server-side credential references.
- Persisted scan jobs, inventory, dependencies, findings, assessment evidence and tenant-scoped reports using PostgreSQL migrations 001–012 and RLS.
- Evidence-backed dependency mapping, deterministic risk rules and backup posture analysis.
- Tenant-scoped CSV/PDF report endpoints and an early-access dashboard.
- OIDC/PKCE sessions, RBAC, durable PostgreSQL job leases, worker process and monitoring configuration.

Relevant implementation entry points observed:
- Cloud workflow: `backend/app/cloud_discovery_api.py`, `backend/app/cloud_discovery_worker.py`, `backend/app/cloud_scan_service.py`.
- Dependency engine: `dependency_engine/mapper.py`.
- Risk engine: `risk_analysis/engine.py`.
- Backup analysis: `backup_discovery/analyzer.py`.
- Frontend: `frontend/src/App.tsx`, `frontend/src/api.ts`, `frontend/src/CloudGrantPanel.tsx`.

Important boundary: README explicitly says provider collectors are scoped vertical slices, not exhaustive inventories; configuration evidence is not proof of successful restore; live cloud scans and real IdP/MFA still require controlled staging/customer acceptance.

## Five service completion gates

### 1. Cloud Asset Discovery
- [ ] Verify grant creation, revocation, tenant ownership, expiry and exact provider scope.
- [ ] Verify AWS/Azure/GCP collectors return normalized assets, coverage notes and provider errors.
- [ ] Verify worker persists scan/job state, inventory and evidence under the correct tenant.
- [ ] Add provider contract tests with mocked SDK responses and failure/timeout cases.
- [ ] Record live read-only acceptance separately for each provider; never infer live readiness from unit tests.

### 2. Dependency Mapping
- [ ] Verify all supported explicit reference fields for AWS/Azure/GCP normalized assets.
- [ ] Test duplicate IDs, self references, cycles, unresolved references and deterministic output.
- [ ] Verify impact/blast-radius semantics and label the graph as metadata-derived, not an application call graph.
- [ ] Verify scan analysis API persists and returns the same graph for the owning tenant.
- [ ] Verify frontend graph and unresolved-reference states against real API responses.

### 3. Risk & Security Assessment
- [ ] Review every rule for evidence source, severity rationale, provider coverage and false-positive boundary.
- [ ] Test public IPv4/IPv6 ingress, encryption, identity/access and unsupported/missing evidence.
- [ ] Verify risk findings include stable codes, evidence references, confidence/limitations and recommendations.
- [ ] Verify risk analysis is tenant-scoped and reproducible for a persisted scan.
- [ ] Add regression fixtures for each supported rule and provider-normalization variant.

### 4. Backup & Disaster Recovery
- [ ] Verify backup plans, vaults, recovery points, retention, encryption and status evidence per provider.
- [ ] Separate configured backup posture from successful restore proof.
- [ ] Show RPO/RTO targets only when customer-supplied; show measured values only from timestamped restore drills.
- [ ] Test missing, stale, unhealthy and contradictory evidence.
- [ ] Verify recovery gap output and frontend/report wording do not overstate recoverability.

### 5. Dashboard & Reporting
- [ ] Verify overview, inventory, risk, dependencies, backup and scan history use tenant-scoped API data (not synthetic demo data).
- [ ] Verify empty/loading/error/partial-coverage states and stale-data timestamps.
- [ ] Connect Historical Exposure only after a tenant-scoped persistent observation ledger and API exist.
- [ ] Verify PDF/CSV exports match persisted scan evidence and safely encode spreadsheet values.
- [ ] Run frontend typecheck/build and end-to-end browser acceptance.

## Historical Exposure PR #110 — integration boundary

PR #110 adds pure passive-evidence and historical timeline helpers, documentation and unit tests in:
- `exposure_intelligence/internet.py`
- `exposure_intelligence/historical.py`
- `tests/test_exposure_intelligence.py`

Its own PR description says these helpers are not yet connected to a customer-facing API, PostgreSQL exposure ledger, scheduled collector or frontend. The legacy route is intentionally excluded because it uses retired authentication/persistence. Therefore this PR is not a complete Historical Exposure feature.

Required next steps:
- [ ] Review helper validation and edge cases; add tests for malformed IP/URL, duplicate evidence keys, invalid ports and contradictory observations.
- [ ] Design tenant-scoped append-only exposure observation schema and migration.
- [ ] Add authenticated API using the current grant and tenant context; do not add active scanning or third-party enumeration.
- [ ] Persist only timestamped, attributable evidence and preserve unknown periods.
- [ ] Add frontend history/timeline view and PDF/CSV fields with explicit evidence boundaries.
- [ ] Run migration, RLS, API, frontend and integration tests.

## Release gates

- [ ] All relevant PR/branch changes reconciled; no unreviewed branch is silently assumed integrated.
- [ ] Full automated test suite, migration checks, security checks, frontend build and container checks pass.
- [ ] Two-tenant isolation and worker recovery tests pass in staging.
- [ ] Customer-authorized live read-only AWS, Azure and GCP acceptance recorded separately.
- [ ] OIDC/MFA, alerts, secrets/key rotation, restore drill, load and independent security review gates recorded.
- [ ] Pilot limitations, operator runbook and customer authorization instructions published.

No deployment, live cloud scan, or merge to main is authorized by this work register.