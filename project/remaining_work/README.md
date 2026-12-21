# ZentraX Discovery — Current delivery register

> Source of truth: the current `main` branch. Last reconciled against commit `5972798d1c99335fcdc1c71f0ccdffeb66cda658` on 2026-12-22. This register separates repository implementation from live customer validation and production acceptance.

## Product scope — five MVP services

### 1. Infrastructure & Asset Discovery

- [x] AWS, Azure and GCP read-only collector adapters exist.
- [x] Tenant-bound cloud grant APIs record authorization reference, approver, expiry and explicit provider scope.
- [x] Server-side credential references and provider identity/scope checks are integrated into the worker path.
- [x] Durable scan jobs persist normalized assets, evidence, provider errors and coverage limitations.
- [ ] Run controlled live scans in dedicated, authorized AWS, Azure and GCP test accounts.
- [ ] Expand service coverage beyond the current documented provider vertical slices.
- [ ] Consider opt-in on-prem inventory only after the cloud MVP is validated; it is not an initial cloud-MVP gate.

### 2. Dependency Mapping

- [x] Explicit-resource-reference dependency mapping is integrated into persisted scan analysis.
- [x] Unresolved references remain visible rather than being guessed.
- [x] Tenant-scoped dependency analysis API and report evidence are present.
- [x] Build an interactive dashboard topology graph with node selection, blast-radius counts, unresolved references and evidence limitations.
- [ ] Expand provider relationship coverage and test large graphs, cycles and incomplete metadata under realistic workloads.
- [ ] Continue to distinguish observed, inferred and unknown relationships.

### 3. Infrastructure Risk & Security Assessment

- [x] Deterministic risk rules with evidence are integrated with persisted cloud scans.
- [x] Tenant-scoped risk analysis API and report data are present.
- [x] Initial industry profile overlays exist.
- [ ] Add customer-configurable policy severity, risk acceptance and approval workflows with audit evidence.
- [ ] Expand control coverage and have security specialists review false positives and finding quality.
- [ ] Keep confidence, coverage and evidence caveats visible; never claim certification or absolute security.

### 4. Backup & Disaster Recovery Assessment

- [x] Evidence-based backup posture analysis is integrated with persisted cloud scan data.
- [x] Backup analysis API and CSV/PDF evidence reporting are present.
- [x] ZentraX PostgreSQL backup, restore, PITR and encrypted cross-container DR automation have CI integration tests.
- [ ] Validate live AWS/Azure/GCP backup metadata and recovery-point evidence in dedicated test accounts.
- [ ] Add customer-defined RPO/RTO targets and report measured gaps.
- [ ] Run provider-native restore drills only with separate written authorization; do not infer restore success from backup configuration.
- [ ] Validate Azure and GCP recovery procedures before claiming provider recovery readiness.

### 5. Infrastructure Dashboard & Reporting

- [x] React + TypeScript + Vite early-access console connects to tenant cloud-discovery APIs.
- [x] Scan history, authorized scan enqueue, asset/finding views and analysis requests are wired.
- [x] Backend CSV and PDF report endpoints are integrated.
- [ ] Build full interactive dependency topology, richer typed analysis views and progress/error/retry presentation.
- [ ] Add complete organization, user, invitation, role and access lifecycle UI.
- [x] Add typed risk/backup summary cards and scan-specific analysis state; allow the audit panel to load for OIDC sessions.
- [ ] Complete browser security, accessibility and pilot-customer acceptance.

## Shared platform and enterprise readiness

### A. PostgreSQL runtime and tenant isolation

- [x] PostgreSQL migrations 001–013 and runtime repositories are present, including membership deactivation controls.
- [x] Tenant row-level security and restricted runtime-role integration tests pass in CI.
- [x] Durable job claiming, tenant allowlists, lease recovery and scan/job completion are implemented.
- [x] Database backup/restore, PITR checks and encrypted cross-container disaster-recovery drill pass in CI.
- [ ] Complete adversarial tenant-isolation and concurrency acceptance in a production-equivalent staging environment.
- [ ] Establish deployment migration orchestration, schema-version gates and rollback/forward-recovery operations.

### B. Identity, authentication and authorization

- [x] Tenant API-key authentication and role checks exist.
- [x] OIDC authorization-code + PKCE, browser-bound state, server-side sessions and membership-backed roles are implemented.
- [x] Cloud-discovery routes accept tenant API key or OIDC session and enforce tenant context.
- [ ] Complete real identity-provider round-trip, MFA policy, user deactivation, invitation and account lifecycle acceptance.
- [ ] Validate session rotation, expiry, logout and role changes in a real browser/IdP staging environment.

### C. Background processing and operations

- [x] PostgreSQL durable queue, worker leases, retry, cancellation and tenant allowlist are implemented.
- [x] PostgreSQL-backed rate limiting, health/readiness endpoints, Prometheus metrics and Alertmanager configuration exist.
- [x] Staging configuration preflight validates required environment shape without exposing secret values.
- [ ] Validate worker crash/retry/recovery and distributed load in a deployed staging environment.
- [ ] Verify real SMTP alert delivery and resolved notifications.
- [ ] Complete managed-secret rotation/revocation operations and operational runbooks.
- [ ] Add recurring scan scheduling only after the pilot workload and customer requirements are defined.

### D. Security, audit and release gates

- [x] Append-only PostgreSQL audit chain and external-anchor integration are implemented.
- [x] Automated dependency audit, Bandit static analysis and Gitleaks secret scanning are in CI.
- [x] OIDC provider fetches enforce HTTPS, reject private IP literals, do not follow redirects and cap response size.
- [ ] Verify external immutable audit retention and key custody in the target deployment.
- [ ] Complete independent security review, DAST, container/image scanning and remediation retests.
- [ ] Run representative load/soak tests and document supported tenant concurrency and provider throttling limits.
- [ ] Review WAF, distributed edge rate limiting, CSP/security headers, data retention/deletion and incident response controls.

### E. Deployment and customer acceptance

- [x] Enterprise Docker Compose, non-root API image, monitoring configuration and staging preflight are present.
- [ ] Deploy a controlled staging environment after AWS Organizations SCP permissions and deployment configuration are approved.
- [ ] Complete live AWS/Azure/GCP scans, real OIDC/MFA, alert delivery, restore acceptance, tenant concurrency tests and pilot-customer sign-off.
- [ ] Complete independent security review and explicit release approval before production.
- [ ] No production deployment or customer-cloud scan is claimed until evidence exists.

## Rules for contributors and coding agents

- Work from current `main` through small, named feature branches and reviewable pull requests.
- Do not merge unrelated ZentraX AI architecture or stale branches into Discovery.
- Read existing code before changing it; reuse working modules and avoid duplicate implementations.
- Keep Discovery read-only: no exploitation, remediation, modification, deletion, restart or recovery action against customer infrastructure.
- Require written customer authorization, narrow scope and least-privilege cloud identities for every real scan.
- Never put secrets or credentials in source control, logs, browser forms, API request bodies or chat.
- Report implementation, unit tests, integration tests, live-provider tests, security review and production validation separately.
- A green CI run is engineering verification, not customer acceptance, certification or proof of production readiness.
- Never claim 100% security or successful recovery without independent evidence.

## Current verified baseline

At the time this register was reconciled, main-branch CI had passed Python tests, PostgreSQL/RLS integration, backup/restore and encrypted DR checks, frontend typecheck/build, Docker/Compose and monitoring validation, and staging-preflight unit tests. Security checks include dependency audit, Bandit and Gitleaks. The live ASI:One provider smoke test is conditional on an API key and is not evidence of live AWS/Azure/GCP validation.

The remaining blockers are primarily external acceptance and deployment: authorized provider accounts, real IdP/MFA, SMTP receiver, production-equivalent staging infrastructure, independent security review, load testing and pilot-customer approval. The AWS account currently connected for deployment work is a member account under an Organizations SCP that explicitly denies several discovery read APIs; its management-account administrator must review that policy before live AWS staging can proceed.
