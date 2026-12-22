# ZentraX Intelligence Core — Architecture Foundation

## Truth in labeling
This is an extensible AI/R&D foundation, not Artificial Superintelligence. The current integration includes an ASI:One adapter, six defensive specialists connected to persisted tenant scans, same-scope historical comparisons, PostgreSQL-backed tenant memory and full-text knowledge retrieval, shared rate limits, model tiers, policy checks and append-only audit events. Some cognitive, feedback and approval modules remain prototypes and are not production execution infrastructure.

## Package map
- `asi_core/cognitive`: reasoning, planning, decision, problem decomposition and research organization.
- `asi_core/agents`: supervisor and six specialist analysis agents. They analyze supplied payloads only; no scanning or remediation is executed here.
- `asi_core/memory`, `knowledge`: in-memory prototypes plus `backend/app/postgres_asi_store.py` durable tenant-scoped storage (migration 014).
- `asi_core/learning`: reviewed feedback ledger; no silent model-weight updates.
- `asi_core/evaluation`: deterministic evaluation helpers.
- `asi_core/models`: ASI:One adapter, explicit provider routing and extension points; approved model tiers are fast/standard/deep.
- `asi_core/tools`: allowlist metadata only; no model-generated tool execution.
- `asi_core/orchestration`: bounded specialist workflow.
- `asi_core/governance`, top-level `safety`: approval records, tenant checks, policy decisions and audit events.
- `model_training`: dataset validation and explicit offline research entry points.
- `database/migrations/014_asi_memory_knowledge.sql`: tenant-RLS tables for assistant memory and knowledge documents.
- `monitoring`: development metric sink.

## Configuration
Set `ASI_ONE_API_KEY` only in a server-side secret manager. Optional: `ASI_ONE_MODEL`, `ASI_ONE_MODEL_FAST`, `ASI_ONE_MODEL_DEEP`, `ASI_ONE_MAX_OUTPUT_TOKENS`, `ASI_ONE_TIMEOUT_SECONDS`, `ZENTRAX_ASI_EXTERNAL_SCAN_SUMMARY_ENABLED`, and `ZENTRAX_ASI_KNOWLEDGE_ENABLED`. Never commit keys or expose them to browser clients.

## Tests
Run `python -m unittest tests.test_asi_core tests.test_zx_asi_architecture`.

## Production gates
1. Integrate authenticated tenant principal from existing backend auth; never trust tenant IDs from request JSON.
2. Validate PostgreSQL assistant memory/knowledge migration 014, backup/restore, retention/deletion and RLS in staging; migrate remaining feedback/approval prototypes to durable stores before enabling them.
3. Add aggregate token accounting, billing-grade tenant budgets, circuit breaker, idempotency and tracing; existing per-minute shared rate limits and request/output bounds are only an initial control.
4. Run provider contract tests and separately authorized live ASI:One/AWS/Azure/GCP account tests; current CI fixtures do not prove customer account coverage.
5. Add prompt-injection, data-exfiltration, cross-tenant and adversarial evaluation.
6. Add observability exports, retention/deletion, encryption/key rotation, privacy review and incident procedures.
7. Training requires licensed/consented datasets, PII screening, provenance, held-out benchmarks, reproducibility and rollback; never train on customer data by default.
8. Any future state-changing tool requires a durable approval record, verified approver identity, scoped authorization, expiry, audit and rollback. Model output is never authorization. No production action tools are currently exposed by the assistant.

## Limitations
No claim of AGI/ASI, autonomous self-improvement, production readiness or validated recovery capability is made. ASI:One is an external provider, not a ZentraX-owned foundation model.