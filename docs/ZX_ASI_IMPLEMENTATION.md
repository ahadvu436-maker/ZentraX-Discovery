# ZX-ASI implementation status (0.1)

## What is implemented in this branch

- A provider adapter for an OpenAI-compatible ASI:One chat API. API credentials are read from server-side environment variables and are never returned to clients.
- Tenant-authenticated FastAPI endpoints: `/api/v1/asi/chat` for the external model and `/api/v1/asi/analysis` for the six offline specialists (mounted by `backend/app/main.py`).
- Persisted scan integration: `POST /api/v1/asi/scans/{scan_id}/analysis` loads only the authenticated tenant's completed PostgreSQL scan and runs all six deterministic specialists over stored assets, dependency edges, findings and available backup evidence.\n- Scan-aware chat: `POST /api/v1/asi/chat` can optionally receive a tenant-owned `scan_id`; it adds bounded specialist and historical outputs to the external model context, never raw cloud credentials or full raw inventory.
- Existing OIDC session and API-key authentication are supported for the ASI routes; `scan:read` is required.
- Optional external model synthesis is off by default. It requires request-level opt-in and `ZENTRAX_ASI_EXTERNAL_SCAN_SUMMARY_ENABLED=true`; only bounded specialist summaries are sent, not raw inventory or credentials.
- Historical comparison uses the nearest earlier successful scan with the same tenant, authorization reference, and exact scope. It reports observed asset/finding changes; it never treats a partial scan's missing records as removals or a missing finding as proof of remediation.
- Persisted backup assessment findings are passed into the recovery specialist; a configured backup is still not treated as proof of restore success.
- Durable tenant-scoped assistant memory and keyword-searchable knowledge documents use PostgreSQL tables from migration `014_asi_memory_knowledge.sql`, forced row-level security, and the existing append-only tenant audit chain.
- Memory/knowledge writes require the new `asi:configure` permission (owner/admin); reads require `scan:read`. Shared PostgreSQL rate limits are applied per tenant and operation.
- Model tiers are explicit: `fast` → `asi1-mini`, `standard` → `asi1`, `deep` → `asi1-ultra`. Approved per-tier overrides are `ASI_ONE_MODEL_FAST`, `ASI_ONE_MODEL`, and `ASI_ONE_MODEL_DEEP`. Output tokens are capped by `ASI_ONE_MAX_OUTPUT_TOKENS` (128–2000) and provider timeout by `ASI_ONE_TIMEOUT_SECONDS` (5–90).
- Tenant knowledge retrieval is disabled unless `ZENTRAX_ASI_KNOWLEDGE_ENABLED=true`; retrieved documents are untrusted reference data and are bounded before being sent to the external model. Customer data is not automatically persisted as memory.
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
- `ASI_ONE_MODEL`: standard model (`asi1`, `asi1-mini`, or `asi1-ultra`)\n- `ASI_ONE_MODEL_FAST`: optional approved fast-tier override\n- `ASI_ONE_MODEL_DEEP`: optional approved deep-tier override\n- `ASI_ONE_MAX_OUTPUT_TOKENS`: bounded output budget (128–2000; default 1200)\n- `ASI_ONE_TIMEOUT_SECONDS`: provider timeout (5–90 seconds; default 45)\n- `ZENTRAX_ASI_EXTERNAL_SCAN_SUMMARY_ENABLED`: must be `true` before a scan summary can be sent to ASI:One\n- `ZENTRAX_ASI_KNOWLEDGE_ENABLED`: optional tenant knowledge retrieval for chat
- `ZENTRAX_TENANT_API_KEY_PEPPER`: cryptographically random secret of at least 32 bytes, stored in a managed secret store
- `ZENTRAX_TENANT_API_KEY_HASHES`: JSON object mapping versioned `hmac-sha256:v1:<64-hex-digest>` values to tenant IDs; API keys must be at least 32 bytes and generated with a CSPRNG. Legacy unkeyed SHA-256 mappings are rejected.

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

## Persisted Discovery scan integration boundaries

- The scan-analysis endpoint requires `ZENTRAX_POSTGRES_DSN` and a completed (`succeeded` or `partial`) scan owned by the authenticated tenant.
- It does not launch a cloud scan, call provider APIs, remediate infrastructure, mutate resources, or initiate restore.
- Historical cross-scan exposure comparison is not implemented in this integration slice; the endpoint explicitly reports this limitation rather than inventing history.
- Exposure analysis uses only explicit `exposure_observations` in collected asset metadata.
- Backup posture is assessed from available collected evidence; it is not proof of restore success.

## Remaining production gates

1. Complete end-to-end testing of persisted scan history, assistant memory, knowledge retrieval, OIDC roles, and rate limits against the target PostgreSQL staging runtime, including tenant isolation and partial-scan behavior.
2. Replace remaining SQLite/demo storage and in-memory ledgers with PostgreSQL repositories, enforced tenant row-level security, migrations, backup, and restore tests.
3. Extend the current tenant/API-key RBAC with durable, centrally managed roles and a durable approval workflow with verified approver identity.
4. Add live provider contract tests, ingress request/response size limits, retries with bounded backoff, quotas, privacy controls, and data-retention/deletion policy.
5. Independently test tenant isolation, prompt injection, data exfiltration, secrets handling, and abuse controls.
6. Implement real cloud inventory connectors only after explicit authorization, least-privilege read-only credentials, scope validation, and audit evidence.
7. Validate every finding against authoritative evidence; calibrate risk scoring using a labeled dataset and independent evaluation.
8. Measure recovery RTO/RPO through controlled restore exercises. A 60-minute recovery target is not a demonstrated capability.
9. Run CI and security scans; obtain independent review before production release.

## Honest capability boundary

All specialist outputs are advisory. An evidence gap is not proof of a vulnerability, and missing logs are not proof that no incident occurred. No remediation, network scan, or restore operation is initiated by these agents.
