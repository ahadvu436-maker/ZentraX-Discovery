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
- Unit tests cover scope validation, account mismatch rejection, inventory normalization and partial collection errors. Run them locally with `pip install -r requirements-cloud.txt && pytest -q`.

**Not implemented yet:** on-prem collectors, full production tenant isolation verification and identity lifecycle, PostgreSQL migration, background scan workers, production dashboard, dependency graph from live provider data, and production-grade evidence-backed risk analysis.

## Planned MVP capabilities

- Authorized cloud and on-prem inventory discovery.
- Normalized asset inventory and dependency mapping.
- Backup and disaster-recovery configuration evidence.
- Rule-based security/resilience gap analysis with evidence references.
- Evidence-backed JSON/Markdown reports and dashboard.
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
- Planned asset normalization, dependency graph, backup evidence, risk rules and report generation.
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
pip install -r requirements-aws.txt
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
