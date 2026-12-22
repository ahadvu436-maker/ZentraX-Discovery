# ZentraX Intelligence Core (ZX-ASI Initiative)

## Status

This is the first integrated assistant foundation, not artificial superintelligence. It connects authenticated Discovery scans and six deterministic specialists to the ASI:One Chat Completions API. Tenant-scoped durable memory and keyword knowledge retrieval are available through PostgreSQL migration 014. It does not train a model, create AGI/ASI, silently learn, or autonomously execute tools.

## Initial capabilities

- Provider adapter for ASI:One's OpenAI-compatible `POST /v1/chat/completions` endpoint.
- Server-side API-key loading from `ASI_ONE_API_KEY`; the key must never be placed in frontend code, request bodies, logs, or source control.
- Explicit `fast`, `standard`, and `deep` model tiers routed to approved ASI:One models; output and timeout bounds are configurable.
- Tenant identity resolved from the existing API-key or OIDC session layer; `scan:read` and `asi:configure` permissions protect assistant routes and memory/knowledge writes.
- Defensive-security system policy, explicit uncertainty, evidence-bound historical scan comparison, tenant knowledge retrieval, PostgreSQL-backed memory, shared tenant rate limits, and no automatic tool execution.
- Provider errors are sanitized so response bodies and credentials are not returned to callers.

## Configuration

Set these variables in the server's secret manager or local untracked environment:

- `ASI_ONE_API_KEY` (required)
- `ASI_ONE_MODEL` (standard tier; defaults to `asi1`)\n- `ASI_ONE_MODEL_FAST` (optional fast-tier override)\n- `ASI_ONE_MODEL_DEEP` (optional deep-tier override)\n- `ASI_ONE_MAX_OUTPUT_TOKENS` (128–2000; defaults to 1200)\n- `ASI_ONE_TIMEOUT_SECONDS` (5–90; defaults to 45)\n- `ZENTRAX_ASI_EXTERNAL_SCAN_SUMMARY_ENABLED=true` to permit optional scan summaries\n- `ZENTRAX_ASI_KNOWLEDGE_ENABLED=true` to enable tenant knowledge retrieval in chat

Official API base URL: `https://api.asi1.ai/v1`. Endpoint: `/chat/completions`.

## Current limitations / release gates

- This slice is not yet mounted as a public FastAPI route.
- No persistent conversation memory, vector retrieval, model training, fine-tuning, agent tool execution, streaming, quotas, or cost accounting is implemented.
- No provider account key was supplied; live API connectivity has not been tested.
- Before production: run the new PostgreSQL migration and staging integration tests; validate OIDC roles, retention/deletion and backup/restore of assistant data; add aggregate token accounting, circuit breaking and tracing; perform prompt-injection and cross-tenant evaluations, privacy review, and independent security review.
- Any agent tool integration must use a server-side allowlist, least-privilege scoped tools, human approval for production mutations, and complete audit records. Model-generated tool requests must never be executed directly.

## Verification

Run `python -m unittest tests.test_asi_core` in the repository environment. This test suite uses a fake provider and does not contact ASI:One.

## Research goal

The ZX-ASI Initiative is an R&D program to evaluate increasingly capable reasoning, planning, memory, learning, and multi-agent systems. ASI:One is an initial external model provider only. Using it is not evidence that ZentraX has created artificial superintelligence.
