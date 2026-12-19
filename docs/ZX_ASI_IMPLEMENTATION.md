# ZX-ASI implementation status (0.1)

## What is implemented in this branch

- A provider adapter for an OpenAI-compatible ASI:One chat API. API credentials are read from server-side environment variables and are never returned to clients.
- Tenant-authenticated FastAPI endpoints: `/api/v1/asi/chat` for the external model and `/api/v1/asi/analysis` for the six offline specialists (mounted by `backend/app/main.py`).
- Six deterministic, offline specialist analyzers: infrastructure inventory, authorized exposure observations, historical events, risk triage, dependency graph validation, and backup/recovery evidence.
- Shared structured findings with evidence references, confidence labels, metrics, and explicit analysis-only status.
- A default specialist registry and bounded workflow orchestration.
- Safety policy, feedback/evaluation primitives, in-memory development memory and knowledge stores, and approval/audit prototypes.
- Unit tests for the specialist analyzers and provider/service boundaries.

## What this is not

This code is not Artificial Superintelligence, AGI, a self-improving model, or a ZentraX-owned foundation model. ASI:One is an external model provider. The specialist analyzers operate only on data explicitly passed to them; they do not perform live scans, exploit systems, restore backups, or make production changes.

## Configure the AI endpoint

Set these server-side environment variables:

- `ASI_ONE_API_KEY`: secret provider credential
- `ASI_ONE_MODEL`: `asi1`, `asi1-mini`, or `asi1-ultra`
- `ZENTRAX_TENANT_API_KEY_HASHES`: JSON object mapping SHA-256 hex digests of high-entropy API keys to tenant IDs

Never commit real API keys or plaintext tenant API keys. Do not send government, regulated, or confidential customer data to an external provider until legal, contractual, data-residency, retention, and security requirements have been reviewed and approved.

Example tenant mapping generation (run in a trusted local secret-management environment, not in source control):

```python
import hashlib, json
api_key = "GENERATE-A-LONG-RANDOM-SECRET"
print(json.dumps({hashlib.sha256(api_key.encode()).hexdigest(): "tenant-example"}))
```

Run the service:

```bash
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000
pytest -q
```

## Remaining production gates

1. Replace SQLite/demo storage and in-memory ledgers with PostgreSQL repositories, enforced tenant row-level security, migrations, backup, and restore tests.
2. Extend the current tenant/API-key RBAC with durable, centrally managed roles and a durable approval workflow with verified approver identity.
3. Add live provider contract tests, ingress request/response size limits, retries with bounded backoff, quotas, privacy controls, and data-retention/deletion policy.
4. Independently test tenant isolation, prompt injection, data exfiltration, secrets handling, and abuse controls.
5. Implement real cloud inventory connectors only after explicit authorization, least-privilege read-only credentials, scope validation, and audit evidence.
6. Validate every finding against authoritative evidence; calibrate risk scoring using a labeled dataset and independent evaluation.
7. Measure recovery RTO/RPO through controlled restore exercises. A 60-minute recovery target is not a demonstrated capability.
8. Run CI and security scans; obtain independent review before production release.

## Honest capability boundary

All specialist outputs are advisory. An evidence gap is not proof of a vulnerability, and missing logs are not proof that no incident occurred. No remediation, network scan, or restore operation is initiated by these agents.
