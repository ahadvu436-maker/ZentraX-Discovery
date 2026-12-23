# ZentraX Discovery

Read-only, authorization-first cloud infrastructure discovery and resilience assessment. The current MVP supports a PostgreSQL-backed AWS, Azure and GCP discovery workflow, evidence-based dependency/risk/backup analysis, tenant-scoped reports and an early-access dashboard.

## Implemented in the repository

- AWS, Azure and GCP read-only collector adapters with explicit account/subscription/project scope validation, provider error reporting and coverage limitations.
- Customer-approved cloud grants and server-side secret references; cloud secrets are not accepted in browser/API scan payloads.
- Persisted scan jobs, inventory, dependencies, findings, assessment evidence and reports using PostgreSQL migrations 001–012 and tenant row-level security.
- Dependency mapping based on explicit resource references; unresolved references remain visible rather than guessed.
- Deterministic, evidence-backed infrastructure risk rules and backup posture analysis. Backup configuration evidence is not proof of a successful restore.
- Tenant-scoped CSV/PDF report endpoints and an early-access dashboard for scan inventory, risk, dependency and backup analysis.
- OIDC authorization-code + PKCE login, browser-bound state, server-side opaque sessions, pre-provisioned tenant membership roles and audited role changes.
- Versioned, peppered HMAC-SHA256 tenant API-key digests; API keys must contain at least 32 bytes of high-entropy token material, and legacy unkeyed SHA-256 mappings are rejected. Configure `ZENTRAX_TENANT_API_KEY_PEPPER` and `ZENTRAX_TENANT_API_KEY_HASHES` through a managed secret store; see `docs/ENTERPRISE_RUNTIME_DEPLOYMENT.md` for secure key migration.
- Durable PostgreSQL job claiming/lease recovery, worker process, deployment Compose configuration, Prometheus/Alertmanager configuration and CI workflows.
- PostgreSQL persistence/RLS integration tests, backup/restore checks, encrypted cross-container disaster-recovery drill, Python tests and frontend typecheck/build.

## API workflow

- `POST /api/v1/cloud-discovery/grants` — create an owner-authorized, read-only grant.
- `GET /api/v1/cloud-discovery/grants` and `DELETE /api/v1/cloud-discovery/grants/{grant_id}` — inspect/revoke grants.
- `POST /api/v1/cloud-discovery` — enqueue an AWS, Azure or GCP scan.
- `GET /api/v1/cloud-discovery/scans` and `GET /api/v1/cloud-discovery/scans/{scan_id}` — retrieve tenant-scoped status and persisted evidence.
- `GET /api/v1/cloud-discovery/scans/{scan_id}/analysis/{dependencies|backup|risks}` — retrieve assessments.
- `POST /api/v1/asi/scans/{scan_id}/analysis` — run the six ZX-ASI specialists against a completed, tenant-owned persisted scan; optional ASI:One synthesis is disabled unless explicitly enabled by deployment policy.
- `POST /api/v1/asi/chat` — tenant-authenticated ASI:One chat with optional selected-scan analysis and tenant knowledge retrieval.
- `PUT/GET/DELETE /api/v1/asi/memory/{key}` — tenant-scoped durable assistant memory; writes require the `asi:configure` permission.
- `POST /api/v1/asi/knowledge`, `GET /api/v1/asi/knowledge/search`, and `DELETE /api/v1/asi/knowledge/{document_id}` — tenant-scoped knowledge document management and search; writes require the `asi:configure` permission.
- `GET /api/v1/cloud-discovery/scans/{scan_id}/report.{csv|pdf}` — export persisted scan evidence.

The legacy `/api/v1/scans` demo workflow uses synthetic data. It must not be described as a live cloud scan. ZX-ASI scan analysis is read-only and advisory; historical cross-scan comparison and live remediation are not included in this integration.



PDF export runtime: the Docker image installs `requirements-pdf.txt` separately with `--no-deps`. The current PDF reports use text and tables only; Pillow is intentionally excluded because ReportLab needs it only for embedding raster images. Do not add image-based PDF features until a patched Pillow release is available and separately audited.

## Local development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
uvicorn backend.app.main:app --reload
pytest -q
```

For a local demo, see [docs/LOCAL_DEMO.md](docs/LOCAL_DEMO.md). For PostgreSQL and worker deployment, see [docs/ENTERPRISE_RUNTIME_DEPLOYMENT.md](docs/ENTERPRISE_RUNTIME_DEPLOYMENT.md). OIDC configuration is documented in [docs/OIDC_SESSION_SETUP.md](docs/OIDC_SESSION_SETUP.md). Use [docs/STAGING_PREFLIGHT.md](docs/STAGING_PREFLIGHT.md) to validate staging configuration before startup, then use [docs/STAGING_ACCEPTANCE_RUNBOOK.md](docs/STAGING_ACCEPTANCE_RUNBOOK.md) to execute and record customer-authorized staging gates. For the USA parent / Bangladesh subsidiary launch sequence, see [docs/DUAL_MARKET_LAUNCH_EXECUTION.md](docs/DUAL_MARKET_LAUNCH_EXECUTION.md); for a customer-specific paid pilot scope, adapt [docs/ENTERPRISE_PILOT_SOW_TEMPLATE.md](docs/ENTERPRISE_PILOT_SOW_TEMPLATE.md) with qualified counsel.

## Production readiness boundary

The main branch CI has passed its automated Python, PostgreSQL/RLS, backup/restore, encrypted disaster-recovery, frontend build, container/Compose and monitoring-configuration checks. This is engineering verification, not customer acceptance or a security certification.

The following still require a controlled staging environment and operator/customer participation:

1. Live read-only AWS, Azure and GCP account scans using customer-approved test identities.
2. Live OIDC identity-provider round-trip, MFA policy and account lifecycle acceptance.
3. Tenant isolation and authorization testing under concurrent real workloads.
4. Worker crash/retry/cancellation and alert-delivery acceptance in the target deployment.
5. Production TLS, managed secrets, key rotation, external immutable audit retention, WAF/distributed rate limits, independent security review and load testing.
6. Pilot customer acceptance and operational runbooks.

The current cloud collectors are scoped vertical slices, not exhaustive inventory of every cloud service. Missing inventory is not proof that an asset does not exist. Review provider permissions, collection errors and coverage limitations. No finding is a guarantee of exploitability, and no backup configuration check guarantees recovery.

## Safety

This product is read-only. It does not exploit, remediate, modify, delete, restart or restore customer resources. Run it only with written customer authorization and least-privilege credentials. Never put cloud credentials in chat, source code, browser forms or API request bodies. Use a managed secret store and workload identity. Do not use fixed local/customer IP addresses as identity or scan targets; use provider control-plane APIs and approved network egress.

Zero Trust is a security architecture approach, not a single certification and not a guarantee of 100% security.
