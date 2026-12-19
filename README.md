# ZentraX Discovery MVP

A read-only, authorization-first infrastructure discovery and resilience assessment platform.

## MVP capabilities
- Authorized cloud/on-prem inventory discovery (connector interfaces included; provider calls are not enabled until credentials and explicit scope are configured).
- Asset inventory and normalized asset records.
- Dependency mapping model and graph API.
- Backup and disaster-recovery configuration evidence collection.
- Rule-based security/resilience gap analysis with evidence references.
- Evidence-backed JSON/Markdown reports.
- Tenant-scoped API keys, audit events, scan scopes and job records.

## Safety boundary
This MVP is read-only by design. It does not exploit systems, change configurations, delete/restart resources, perform remediation, or initiate recovery. Run collectors only with written customer authorization and least-privilege read-only credentials. The included demo collector uses synthetic data only.

## Architecture
- FastAPI modular backend
- PostgreSQL-ready SQLAlchemy data layer (SQLite is the local default)
- Read-only collector abstraction and synthetic demo provider
- Asset normalization, dependency graph, backup evidence, risk rules, report generation
- Tenant-scoped records and audit logging
- Docker-ready deployment

## Quick start
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn backend.app.main:app --reload
```
Open http://127.0.0.1:8000/docs

## Demo workflow
1. Create a tenant API key using the local bootstrap instructions in `docs/LOCAL_DEMO.md`.
2. Start a demo scan with the API key and an explicit scope.
3. Fetch scan assets, dependency edges, findings and report.
4. Review evidence before treating any finding as confirmed.

## Configuration
Copy `.env.example` to `.env`. Never commit real credentials. Production deployments must use a managed secrets store, TLS, MFA/SSO, hardened database access, backups, rate limits and external audit retention.

## Status
MVP scaffold. Cloud provider collectors are interfaces/stubs until a customer-authorized read-only connector is implemented and tested. No production security guarantee is implied.
