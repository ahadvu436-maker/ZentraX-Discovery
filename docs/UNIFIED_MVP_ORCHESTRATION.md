# Unified MVP Service Orchestration

## What is integrated in this change

The new `backend.app.mvp_orchestrator.run_unified_discovery` composes the
existing AWS/Azure/GCP read-only collector dispatch with the existing asset
normalizer, dependency mapper, backup analyzer, and deterministic risk engine.

The result preserves provider evidence, reports collection errors as a
`partial` scan rather than silently treating incomplete inventory as complete,
and labels the operation read-only. It does not fabricate resource identifiers.

## Authorization and credentials

The orchestration function requires an authorization reference, but that string
is not proof that written customer authorization has been independently
verified. Its caller must verify authorization and resolve credentials using a
server-side credential source. Cloud secrets must never be sent in API payloads,
committed to Git, or pasted into chat.

## Current boundaries

- This is an integrated application service, not yet a customer-facing API route.
- It runs synchronously; durable background jobs, retries, cancellation, and
  scan-state persistence for live provider scans are not implemented here.
- The current PostgreSQL scan endpoint still creates synthetic demo inventory.
- Provider coverage remains limited to the resource types implemented by each
  connector and the permissions granted to the customer identity.
- No writes, remediation, restore, or recovery operations are performed.
- The integration tests use mocked provider results. They do not validate live
  customer cloud accounts or credentials.

## Next integration work

1. Persist normalized live scan output through tenant-scoped PostgreSQL repository methods.
2. Add durable job records, worker execution, retries, idempotency, and cancellation.
3. Expose a customer API endpoint only after authorization records and server-side
   credential references have a reviewed lifecycle.
4. Add provider-specific contract tests and customer-owned disposable-account tests.
5. Complete identity federation/MFA, durable audit verification, dashboard, and
   end-to-end security/performance validation.
