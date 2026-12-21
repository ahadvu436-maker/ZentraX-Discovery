# Controlled staging acceptance runbook

## Purpose and release boundary

This runbook is for a customer-authorized, production-equivalent staging environment. It is not evidence that live cloud, SSO, alert delivery, or customer acceptance has already passed. Keep the release marked **not production-ready** until every applicable gate has recorded evidence and an independent reviewer has approved it.

## Safety and access prerequisites

- Obtain written authorization defining provider, tenant, account/subscription/project, resource scope, test window, permitted API calls, data handling, and named approver.
- Use dedicated test tenants and read-only customer identities. Never use broad Owner/Administrator roles.
- Inject credentials through the deployment secret manager and workload identity. Never paste secrets into chat, issues, source files, CI logs, browser forms, or test evidence.
- Use synthetic/non-production assets wherever possible. Do not run restore, mutation, remediation, or destructive tests against customer production resources.
- Record UTC timestamps and secret version identifiers only; never record secret values, tokens, private keys, or personal data.
- Stop immediately if the observed account, tenant, project, subscription, or resource scope differs from the written authorization.

## Test record template

For each test, record: test ID; date/time UTC; environment; provider/IdP; tenant identifier (non-sensitive internal ID); approved scope; operator; approver; software commit; test steps; expected result; observed result; job/scan IDs; evidence location and checksum; pass/fail/blocked; defect reference; reviewer and review date. Redact account secrets and sensitive resource metadata.

## Gate 1 — Cloud provider identity and discovery

Run separately for AWS, Azure, and GCP.

1. Confirm the configured tenant/provider binding resolves to the intended credential reference.
2. Confirm provider identity and exact account, subscription, or project before collection.
3. Submit a scan for only the approved scope.
4. Verify inventory records, provider errors, unsupported services, and coverage limitations are persisted.
5. Compare a sample against the provider console/API inventory and record expected versus observed resources.
6. Verify dependency links are based on explicit provider references; unresolved references remain unresolved.
7. Verify risk and backup findings include evidence and explain limitations. A configured backup is not proof of a successful restore.
8. Export CSV and PDF; verify tenant ownership, content, timestamps, evidence, and stable checksums.
9. Revoke the grant and verify subsequent jobs fail closed.

Pass criteria: identity/scope match authorization; no write operations; partial failures are visible; report contents match persisted evidence; revoked grants cannot start new scans.

## Gate 2 — Tenant isolation and authorization

1. Create two dedicated test tenants with separate users, grants, scans, and reports.
2. Attempt cross-tenant reads/exports for scans, jobs, grants, assessment endpoints, and report URLs using the other tenant's session.
3. Attempt role-restricted operations as analyst, admin, and owner.
4. Repeat with concurrent requests and worker jobs.
5. Inspect audit records for authorization denials and privileged membership changes.

Pass criteria: every cross-tenant attempt is denied without leaking object existence or content; role boundaries hold; audit records are attributable and tamper-evident. Capture request IDs and redacted responses.

## Gate 3 — Real OIDC/SSO acceptance

1. Configure the real staging issuer, client, HTTPS redirect URI, and dedicated tenant.
2. Pre-provision test users and database membership roles; verify login does not auto-create users or elevate roles.
3. Complete browser login and verify state-cookie binding, PKCE S256, issuer, audience, nonce, and callback validation.
4. Verify analyst/admin/owner authorization boundaries and customer-required MFA policy.
5. Verify session rotation, expiry, logout, replay rejection, cross-origin request rejection, and role change audit events.
6. Verify user deactivation and IdP revocation behavior; document any lifecycle operation that remains manual.

Pass criteria: expected IdP and membership identity are enforced; no role is sourced from untrusted client input; session and CSRF controls behave as configured. This gate requires the customer's real IdP and browser testing.

## Gate 4 — Worker resilience

In staging only, enqueue test jobs and deliberately terminate a worker process during a controlled scan.

- Verify lease expiry and recovery.
- Verify no duplicate completed scan/report is produced.
- Verify cancellation and provider errors reach terminal states.
- Verify a worker outside its tenant allowlist cannot claim the job.
- Verify restart and database reconnection behavior.

Pass criteria: jobs recover predictably, tenant boundaries remain intact, and all terminal outcomes are visible and auditable.

## Gate 5 — Monitoring and incident response

1. Confirm Prometheus scrapes API and worker metrics only on private service networking.
2. Configure Alertmanager SMTP/receiver credentials via the secret manager.
3. Trigger a controlled test alert; verify firing and resolved notifications reach the intended on-call destination.
4. Verify alert routing, escalation, dashboard visibility, retention, and incident runbook ownership.
5. Confirm no tenant IDs, resource IDs, secrets, or high-cardinality sensitive labels are exposed in metrics.

Pass criteria: delivery is observed end-to-end, not merely inferred from valid YAML.

## Gate 6 — Backup, restore, and key recovery

1. Verify database backup/PITR policy and retention against the customer RPO/RTO.
2. Restore into an isolated recovery environment and verify schema, tenant RLS, scan evidence, audit continuity, and report retrieval.
3. Verify encryption-key recovery through the approved key-management process.
4. Record measured recovery point and recovery time.
5. Do not perform a customer production restore without separate written authorization and a rollback plan.

Pass criteria: recovery objectives are met and independently reviewed.

## Gate 7 — Independent security and load review

Before production, complete an independent review covering threat model, authentication/session handling, authorization, tenant isolation, secrets, dependency vulnerabilities, container/image hardening, network exposure, audit integrity, rate limiting/WAF, data retention/deletion, incident response, and backup-key recovery. Run load/soak tests with representative tenant concurrency and cloud API throttling. Track and remediate all critical/high findings.

## Release decision

A green CI run verifies repository automation only. Production approval requires signed evidence for all applicable gates, approved operational runbooks, security review, customer acceptance, and an explicit release decision. If any gate is blocked by missing credentials, IdP access, alert receiver, or customer authorization, record it as **blocked**, not passed.
