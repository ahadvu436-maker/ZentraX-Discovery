# ZentraX Discovery MVP

A read-only, authorization-first infrastructure discovery and resilience assessment platform.

## Current implementation status

- FastAPI demo API with synthetic demo data.
- Tenant-specific API key authentication maps SHA-256 key hashes to tenant IDs; missing or invalid configuration fails closed.
- RBAC enforced on API routes with Owner/Admin/Analyst/Viewer roles; unmapped tenants default to Viewer.
- Local environment-backed secret provider, Fernet field-encryption helper, HMAC audit-chain verification helper, and per-process API rate limiting.
- AWS read-only collector implemented for EC2 instances, VPCs, subnets, security groups, EBS volumes, RDS, S3 bucket metadata, AWS Backup plans, vaults and recovery-point metadata.
- AWS collector verifies that the active credentials resolve to the explicitly authorized 12-digit AWS account before collecting.
- AWS collector reports service-level collection errors and known coverage limitations.
- Evidence-backed dependency mapper: explicit resource references only, unresolved references and transitive blast-radius counts.
- Backup/DR posture analyzer: deterministic checks for backup schedule evidence, explicit encryption-off and unhealthy recovery-point status; it never claims restore success.
- Deterministic risk engine: evidence-carrying findings for public exposure, encryption, unhealthy status, dependency blast radius and backup findings.
- Seven industry assessment overlays (small business, medium business, enterprise, finance, healthcare, government and critical infrastructure); mandatory security controls cannot be weakened by a profile.
- Tenant-scoped API analysis routes for dependency, backup and risk assessment, plus CSV report export.
- PostgreSQL runtime persistence for the FastAPI demo API when `ZENTRAX_POSTGRES_DSN` is configured; tenant-owned demo tables enforce PostgreSQL RLS with transaction-local tenant context. Local development retains SQLite fallback when PostgreSQL is not configured.
- Unit tests cover scope validation, account mismatch rejection, inventory normalization, analysis engines, profile guardrails and API tenant boundaries. Run with `pip install -r requirements-cloud.txt && pytest -q`.

**Still not complete:** live AWS/Azure/GCP customer-account validation, on-prem collectors, production migration orchestration and deployment, MFA and full identity lifecycle (invitation, deactivation and session revocation), browser CSRF/origin policy, full end-to-end persistence verification across all five services, provider-specific dependency enrichment and live backup/DR evidence, distributed concurrency limits, production dashboard and topology views, independent security review, load testing and production deployment. The Phase-20 branch includes OIDC authorization-code + PKCE login, server-side sessions, database-backed tenant membership roles and API session authentication; real identity-provider configuration and live round-trip testing remain deployment gates.

## Planned MVP capabilities

- Authorized cloud and on-prem inventory discovery.
- Normalized asset inventory and dependency mapping.
- Backup and disaster-recovery configuration evidence.
- Rule-based security/resilience gap analysis with evidence references.
- Evidence-backed JSON, CSV and PDF report exports; the production dashboard remains outstanding.
- Tenant-scoped authentication, audit events, scan scopes and background jobs.

See [Security Core controls and limitations](docs/SECURITY_CORE.md) for role permissions, encryption/secrets setup, rate-limit behavior and production blockers.

## Safety boundary

This MVP is read-only by design. It does not exploit systems, change configurations, delete/restart resources, perform remediation, or initiate recovery. Run collectors only with written customer authorization and appropriately scoped read-only credentials. Never place cloud credentials in API request bodies, source code, chat messages or committed files. The included demo provider uses synthetic data only.

AWS uses the runtime credential chain or an injected boto3 session; S3 bucket listing is account-wide and requires explicit account authorization. Azure uses DefaultAzureCredential and Azure Resource Graph for explicitly supplied subscription IDs. GCP uses Application Default Credentials and Cloud Asset Inventory for explicitly supplied project IDs. No provider accepts credentials in API request bodies.

A missing asset or collection error is not proof that a resource does not exist. Review collection errors, permissions and coverage limitations before interpreting results.

## Architecture direction

- FastAPI modular backend.
- PostgreSQL runtime data layer for the API when configured; SQLite is retained only as a local-development fallback.
- Read-only collector abstraction and synthetic demo provider.
- Independent provider connectors with explicit authorization scope.
- Asset normalization, conservative dependency graph, backup evidence analysis, deterministic risk rules, industry overlays and CSV export are implemented as early modules; live validation and production integration remain outstanding.
- Production tenant isolation, managed secrets, audit retention and hardened deployment remain required before customer production use.

## Quick start: local demo

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn backend.app.main:app --reload
```

Open http://127.0.0.1:8000/docs

## Cloud connector dependencies and tests

```bash
pip install -r requirements-cloud.txt
pytest -q
```

To use the collector in an authorized test environment, configure credentials through the AWS SDK credential chain or inject a boto3 session in code. First use a dedicated test account and confirm the customer-approved account ID and regions. Do not connect it to a production account until authorization, IAM policy review, tenant isolation and operational safeguards are complete.

## Demo workflow

1. Create a local demo API key using `docs/LOCAL_DEMO.md`.
2. Start a synthetic demo scan with an explicit scope.
3. Fetch scan assets, dependency edges, findings and report.
4. Review evidence before treating any finding as confirmed.

## Configuration and production readiness

Set `ZENTRAX_POSTGRES_DSN` to a restricted PostgreSQL application-role DSN and apply migrations `001` through `012` before startup; PostgreSQL tenant API-key mappings must use UUID tenant IDs. Without the DSN, the API uses its local SQLite development fallback. Copy `.env.example` to `.env`. Never commit real credentials. Production deployments require managed secrets, key rotation, TLS, MFA/SSO, verified tenant isolation, hardened database access, tested backups, distributed rate limits, persistent immutable audit retention, monitoring and external security review. Current security helpers are not a production certification.

## Persisted cloud scan API

The PostgreSQL-backed cloud workflow is separate from the synthetic demo endpoints.
Use a tenant-approved grant and server-side credential binding to enqueue a scan:

- `POST /api/v1/cloud-discovery/grants` — create a customer-approval-backed, read-only grant (owner / `security:configure` only).
- `GET /api/v1/cloud-discovery/grants` — list active tenant grants.
- `DELETE /api/v1/cloud-discovery/grants/{grant_id}` — revoke a tenant grant; creation and revocation append to the audit hash chain.
- `POST /api/v1/cloud-discovery` — enqueue AWS, Azure or GCP read-only discovery.
- `GET /api/v1/cloud-discovery/scans` — tenant-scoped scan history and job status.
- `GET /api/v1/cloud-discovery/scans/{scan_id}` — persisted assets, dependencies, findings and evidence.
- `GET /api/v1/cloud-discovery/scans/{scan_id}/analysis/dependencies` — persisted dependency graph and unresolved references.
- `GET /api/v1/cloud-discovery/scans/{scan_id}/analysis/backup` — persisted backup posture evidence.
- `GET /api/v1/cloud-discovery/scans/{scan_id}/analysis/risks` — persisted risk assessment.
- `GET /api/v1/cloud-discovery/scans/{scan_id}/report.csv` and `report.pdf` — exports from the same persisted cloud scan.

Migration 011 adds persisted dependency, backup, risk, provider-error and limitation JSON to the existing RLS-protected `scans` rows. The dashboard uses this PostgreSQL-backed workflow; the legacy `/api/v1/scans` routes remain synthetic demo endpoints and must not be presented as live provider discovery.

The enterprise Compose stack exposes API and worker services on the private Compose network only. Attach an authenticated TLS reverse proxy or private load balancer using the `api:8000` service name; do not depend on a fixed customer or operator local IP.

Before a grant can run, configure a tenant/provider/credential-reference binding in
`ZENTRAX_CLOUD_IDENTITY_BINDINGS`. The referenced AWS external ID, Azure client
secret, or GCP service-account JSON is retrieved server-side from AWS Secrets
Manager; only opaque references are stored in PostgreSQL. AWS uses STS
AssumeRole with an external ID. Azure uses a service principal. GCP uses a
service account with read-only Cloud Asset Inventory scope. The worker calls
provider control-plane APIs outbound; customer local IP addresses are not used
as credentials or as a scan target. Private-endpoint or enterprise egress
allowlisting requirements must be agreed with the customer and configured
separately.

## Project status

Early MVP engineering in progress. The AWS, Azure and GCP connectors are limited read-only inventory vertical slices—not complete cloud inventory products or production security certifications. Coverage depends on provider APIs, permissions and indexed resource types. No production security or recovery guarantee is implied.
