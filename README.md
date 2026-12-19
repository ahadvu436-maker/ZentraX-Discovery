# ZentraX Discovery MVP

A read-only, authorization-first infrastructure discovery and resilience assessment platform.

## Current implementation status

- FastAPI demo API with synthetic demo data.
- Tenant-specific API key authentication maps SHA-256 key hashes to tenant IDs; missing or invalid configuration fails closed.
- RBAC enforced on API routes with Owner/Admin/Analyst/Viewer roles; unmapped tenants default to Viewer.
- Local environment-backed secret provider, Fernet field-encryption helper, HMAC audit-chain verification helper, and API rate limiting with Redis-backed distributed mode when configured (local in-process fallback only for development).
- AWS read-only collector implemented for EC2 instances, VPCs, subnets, security groups, EBS volumes, RDS, S3 bucket metadata, AWS Backup plans, vaults and recovery-point metadata.
- AWS collector verifies that the active credentials resolve to the explicitly authorized 12-digit AWS account before collecting.
- AWS collector reports service-level collection errors and known coverage limitations.
- Evidence-backed dependency mapper: explicit resource references only, unresolved references and transitive blast-radius counts.
- Backup/DR posture analyzer: deterministic checks for backup schedule evidence, explicit encryption-off and unhealthy recovery-point status; it never claims restore success.
- Deterministic risk engine: evidence-carrying findings for public exposure, encryption, unhealthy status, dependency blast radius and backup findings.
- Seven industry assessment overlays (small business, medium business, enterprise, finance, healthcare, government and critical infrastructure); mandatory security controls cannot be weakened by a profile.
- Tenant-scoped API analysis routes for dependency, backup and risk assessment, plus CSV report export.
- PostgreSQL baseline migration with tenant-owned tables and row-level security policies; SQLite remains the active demo database.
- Unit tests cover scope validation, account mismatch rejection, inventory normalization, analysis engines, profile guardrails and API tenant boundaries. Run with `pip install -r requirements-cloud.txt && pytest -q`.

**Still not complete:** live AWS/Azure/GCP account validation, on-prem collectors, PostgreSQL runtime integration and migration runner, background scan workers/scheduling, OIDC/SSO and MFA, per-user identity lifecycle/RBAC, managed secrets and key rotation integration, live Redis connectivity/multi-worker validation, durable tamper-evident audit storage, production dashboard, PDF export, live provider dependency enrichment, independent security review and deployment.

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
- PostgreSQL-ready data layer (SQLite is currently used by the local demo).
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

Copy `.env.example` to `.env`. Never commit real credentials. Production deployments require managed secrets, key rotation, TLS, MFA/SSO, verified tenant isolation, hardened database access, tested backups, distributed rate limits, persistent immutable audit retention, monitoring and external security review. Current security helpers are not a production certification.

## Project status

Early MVP engineering in progress. The AWS, Azure and GCP connectors are limited read-only inventory vertical slices—not complete cloud inventory products or production security certifications. Coverage depends on provider APIs, permissions and indexed resource types. No production security or recovery guarantee is implied.
