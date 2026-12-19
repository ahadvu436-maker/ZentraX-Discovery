# ZentraX Intelligence Core (ZX-ASI Initiative)

## Status

This is the first integration foundation, not artificial superintelligence. It connects the backend to the documented ASI:One Chat Completions API through a provider adapter. It does not train a model, create AGI/ASI, retain long-term memory, or autonomously execute tools.

## Initial capabilities

- Provider adapter for ASI:One's OpenAI-compatible `POST /v1/chat/completions` endpoint.
- Server-side API-key loading from `ASI_ONE_API_KEY`; the key must never be placed in frontend code, request bodies, logs, or source control.
- Model selection restricted to `asi1`, `asi1-mini`, and `asi1-ultra`.
- Tenant identifier required at the service boundary; tenant isolation must still be enforced by the authenticated API/database layer before exposing this service to customers.
- Defensive-security system policy, explicit uncertainty, and no automatic tool execution.
- Provider errors are sanitized so response bodies and credentials are not returned to callers.

## Configuration

Set these variables in the server's secret manager or local untracked environment:

- `ASI_ONE_API_KEY` (required)
- `ASI_ONE_MODEL` (optional; defaults to `asi1`)

Official API base URL: `https://api.asi1.ai/v1`. Endpoint: `/chat/completions`.

## Current limitations / release gates

- This slice is not yet mounted as a public FastAPI route.
- No persistent conversation memory, vector retrieval, model training, fine-tuning, agent tool execution, streaming, quotas, or cost accounting is implemented.
- No provider account key was supplied; live API connectivity has not been tested.
- Before production: wire authenticated tenant context from the existing auth layer, add tenant-scoped persistence and retention controls, rate/cost limits, timeouts/retries/circuit breaking, tracing, prompt-injection evaluations, privacy review, and independent security review.
- Any agent tool integration must use a server-side allowlist, least-privilege scoped tools, human approval for production mutations, and complete audit records. Model-generated tool requests must never be executed directly.

## Verification

Run `python -m unittest tests.test_asi_core` in the repository environment. This test suite uses a fake provider and does not contact ASI:One.

## Research goal

The ZX-ASI Initiative is an R&D program to evaluate increasingly capable reasoning, planning, memory, learning, and multi-agent systems. ASI:One is an initial external model provider only. Using it is not evidence that ZentraX has created artificial superintelligence.
