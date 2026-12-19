# ZentraX Discovery — Production Readiness Workplan

This is the single tracking plan for completing the product. Status is evidence-based; a code path or unit test is not equivalent to a live-provider or production validation.

## Operating boundaries

- All engineering changes stay on `work/combined-integration-test` and its draft PR.
- Do not merge to `main`, deploy, run customer scans, or use production/customer credentials without explicit approval.
- Cloud discovery remains read-only and requires a current tenant-scoped authorization record and exact scope.
- Mark an item complete only when its acceptance evidence is recorded below.

## Current baseline

- [x] Redis-backed distributed API rate limiter implemented; production configuration fails closed if Redis is missing/unavailable.
- [x] PostgreSQL durable job queue foundation implemented with tenant RLS, atomic claims, leases, heartbeat, retry and cancellation.
- [x] Browser OIDC Authorization Code + PKCE foundation implemented with state/nonce checks, MFA claim gate, pre-provisioned tenant membership, signed HttpOnly sessions and server-side revocation.
- [x] Exact cloud-scope validation rejects wildcard characters in API scan paths and worker payloads.
- [x] CI previously passed on commit `1331d8577a54f46bdb5ff7dd7b7d702216ed551a`: security checks, pytest/PostgreSQL integration, dashboard lint/build. Re-run after any subsequent change.
- [ ] Live AWS/Azure/GCP provider account integration is NOT TESTED.
- [ ] Live OIDC identity-provider and provider-specific MFA behavior is NOT TESTED.
- [ ] Production deployment, independent penetration test and disaster-recovery exercise are NOT TESTED.

## Latest engineering progress

- Shared product API request-identity dependency added on the development branch. Product routes that use the existing `tenant` and `require_permission` dependencies can now authenticate either a server-validated browser session or a retained service API key.
- Browser-session authorization now uses the current database membership role rather than requiring the role claim embedded at login to remain unchanged. A changed/invalid browser cookie does not silently downgrade to API-key authentication.
- Added focused tests for live-role use, invalid-cookie downgrade rejection and service-key compatibility.
- Commit sequence includes shared identity work (`d109e8e` through `843cc0e`) and subsequent CSRF changes (`92e1121`, `d00c766`, `21f92a5`).
- Latest verified CI before the CSRF changes: Tests, Security checks and Dashboard build all PASS on `843cc0e`. The new CSRF changes require fresh CI verification.
- Browser-session CSRF Origin validation now rejects missing, malformed and cross-origin `Origin` headers on unsafe `/api/*` requests; safe reads and service API-key-only requests are not subject to this browser-cookie check. Focused unit tests cover the allow/deny cases. End-to-end browser/dashboard behavior and deployed proxy configuration remain NOT TESTED.
- Remaining identity work: route-by-route audit (including admin routers and every protected endpoint), full RBAC negative tests, invitation/provisioning, refresh/recovery policy and end-to-end dashboard session flow.

## Workstreams and acceptance criteria

### A. Identity, authentication and account lifecycle
- [ ] Migrate every protected `/api/v1/*` product route from API-key-only auth to a shared, tested identity dependency supporting browser sessions and explicitly retained service/API credentials.
- [ ] Enforce permissions from the current database membership on every request; do not trust stale role claims.
- [ ] Add safe user invitation/provisioning, membership changes, role changes and immediate revocation with audit events.
- [ ] Implement recovery policy (recovery codes or enterprise IdP recovery); never build insecure email-only account takeover.
- [ ] Decide refresh/session renewal policy, rotation and concurrent-session limits.
- [ ] Verify CSRF protection in the deployed dashboard/browser flow, including trusted-origin configuration and reverse-proxy behavior.
- [ ] Add WebAuthn/passkey enrollment only after a reviewed ceremony and recovery design.
- Acceptance: route-by-route auth matrix, negative authorization tests, session revocation tests, migration tests and live IdP test evidence.

### B. Tenant authorization and data isolation
- [ ] Audit every query, report, export, admin action and dashboard API for tenant scoping and RLS.
- [ ] Test cross-tenant read/write attempts for every resource type using the real least-privilege PostgreSQL runtime role.
- [ ] Review migration ownership, grants, FORCE ROW LEVEL SECURITY, connection pooling and tenant context reset.
- [ ] Ensure audit evidence is append-only, verifiable and retained under an explicit policy.
- Acceptance: adversarial two-tenant integration suite, role/grant inspection and independent review.

### C. Cloud provider integrations
- [ ] Build isolated, customer-authorized test environments for AWS, Azure and GCP.
- [ ] Verify each connector's identity, exact account/subscription/project scope, read-only permissions, pagination, throttling and partial-error reporting.
- [ ] Verify authorization expiry/revocation is rechecked immediately before provider calls.
- [ ] Add provider contract tests and sanitized integration evidence; never store customer secrets in requests or source control.
- Acceptance: separate signed-off integration report per provider; no provider marked live-tested based only on mocks.

### D. Durable jobs and backend reliability
- [ ] Add recurring schedule persistence/materialization with tenant isolation and duplicate prevention.
- [ ] Add dead-letter queue inspection/replay/retention controls and audited operator actions.
- [ ] Add job metrics, structured logs, tracing, queue-age alerts and worker health endpoints.
- [ ] Test worker crash, lease expiry, duplicate delivery, lost heartbeat, database outage and multi-worker contention.
- [ ] Define bounded retry/backoff and terminal failure semantics for every job type.
- Acceptance: PostgreSQL/Redis integration suite and repeatable multi-worker failure/load test report.

### E. Dashboard and reporting
- [ ] Complete user/admin dashboard flows against authenticated APIs.
- [ ] Add tenant-aware member/access management UI only after backend authorization is complete.
- [ ] Verify scan status, findings, dependencies, evidence and CSV/PDF export all enforce tenant access.
- [ ] Add accessible loading, empty, error and permission-denied states.
- Acceptance: end-to-end tests for owner/admin/analyst/viewer across at least two tenants.

### F. Operations, secrets, backup and recovery
- [ ] Integrate managed secret storage and documented rotation for OIDC, database, encryption and provider credentials.
- [ ] Enforce TLS, secure cookie/domain policy, trusted proxy settings, CORS and security headers for the target deployment.
- [ ] Define database backup schedule, encryption, retention, restore drills and recovery objectives.
- [ ] Add monitoring, alert routing, incident response runbooks and operational ownership.
- [ ] Add deployment/rollback automation with migration compatibility checks.
- Acceptance: restore drill, rollback rehearsal, configuration review and operational sign-off.

### G. Independent security assurance and release
- [ ] Threat-model review covering identity, tenant boundaries, cloud authorization, worker trust and supply chain.
- [ ] Independent penetration test and remediation of all critical/high findings.
- [ ] Dependency, secret, SAST and DAST checks on the release candidate.
- [ ] Release checklist and explicit customer-readiness limitations.
- Acceptance: signed review report, no unresolved critical/high issues, all release gates green.

## Execution order

1. Complete route-level identity and tenant authorization design; add tests before changing enforcement.
2. Complete tenant-isolation audit and provider authorization revalidation.
3. Finish queue lifecycle, scheduling, dead-letter and worker failure handling.
4. Complete dashboard/report flows against the final auth model.
5. Complete managed secrets, monitoring, backups, restore and rollback.
6. Run live provider/IdP integration in isolated authorized test tenants.
7. Independent security review; only then request explicit merge/deployment approval.

## Evidence log

| Date / commit | Evidence | Result |
|---|---|---|
| `1331d8577a54f46bdb5ff7dd7b7d702216ed551a` | Security workflows, pytest + PostgreSQL integration, dashboard lint/build | PASS (at that commit; rerun required after changes) |
| Current branch | Live AWS/Azure/GCP, live OIDC, production deployment, restore drill, independent penetration test | NOT TESTED |

Update this document whenever a workstream changes state. Do not turn NOT TESTED into PASS without evidence.
