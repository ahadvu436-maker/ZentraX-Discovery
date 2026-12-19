# ZentraX Intelligence Core — Architecture Foundation

## Truth in labeling
This is an extensible AI/R&D foundation, not Artificial Superintelligence. It includes an ASI:One adapter, bounded reasoning/planning interfaces, six defensive analysis agents, registry/workflow, development-only memory and knowledge stores, feedback collection, evaluation helpers, approval metadata, tenant-scoped PostgreSQL schema, policy checks, audit and monitoring primitives.

## Package map
- `asi_core/cognitive`: reasoning, planning, decision, problem decomposition and research organization.
- `asi_core/agents`: supervisor and six specialist analysis agents. They analyze supplied payloads only; no scanning or remediation is executed here.
- `asi_core/memory`, `knowledge`: in-memory development adapters with tenant separation.
- `asi_core/learning`: reviewed feedback ledger; no silent model-weight updates.
- `asi_core/evaluation`: deterministic evaluation helpers.
- `asi_core/models`: ASI:One adapter, provider router and extension points.
- `asi_core/tools`: allowlist metadata only; no model-generated tool execution.
- `asi_core/orchestration`: bounded specialist workflow.
- `asi_core/governance`, top-level `safety`: approval records, tenant checks, policy decisions and audit events.
- `model_training`: dataset validation and explicit offline research entry points.
- `database/asi_schema.sql`: tenant-RLS schema proposal.
- `monitoring`: development metric sink.

## Configuration
Set `ASI_ONE_API_KEY` only in a server-side secret manager. Optional: `ASI_ONE_MODEL=asi1|asi1-mini|asi1-ultra`, `APP_ENV`, `ASI_TIMEOUT_SECONDS`. Never commit keys or expose them to browser clients.

## Tests
Run `python -m unittest tests.test_asi_core tests.test_zx_asi_architecture`.

## Production gates
1. Integrate authenticated tenant principal from existing backend auth; never trust tenant IDs from request JSON.
2. Replace in-memory stores/ledgers with PostgreSQL repositories using transaction-scoped RLS.
3. Add authenticated FastAPI routes, quotas, size limits, retries, circuit breaker, idempotency and rate limits.
4. Add provider contract tests and separately authorized live account tests.
5. Add prompt-injection, data-exfiltration, cross-tenant and adversarial evaluation.
6. Add observability exports, retention/deletion, encryption/key rotation, privacy review and incident procedures.
7. Training requires licensed/consented datasets, PII screening, provenance, held-out benchmarks, reproducibility and rollback; never train on customer data by default.
8. State-changing tools require authenticated approval, scoped authorization, expiry, audit and rollback. Model output is never authorization.

## Limitations
No claim of AGI/ASI, autonomous self-improvement, production readiness or validated recovery capability is made. ASI:One is an external provider, not a ZentraX-owned foundation model.