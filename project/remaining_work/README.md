# ZentraX Discovery — Remaining Work Project

> Working source of truth: `enterprise-readiness/phase-20-postgres-runtime`
> This folder tracks unfinished implementation work. It does not claim that any item is complete merely because a module or prototype exists.

## Product scope — five MVP services

### 1. Infrastructure & Asset Discovery
- [x] AWS read-only collector foundation for documented EC2, VPC, subnet, security-group, EBS, RDS, S3 metadata and AWS Backup resources.
- [x] Azure and GCP collector modules exist.
- [ ] Expose the authorized cloud-discovery adapter through tenant-bound API routes.
- [ ] Add persisted tenant-owned cloud authorization records and server-side credential references.
- [ ] Validate AWS account identity and Azure subscription / GCP project identity against the approved tenant scope at runtime.
- [ ] Persist normalized live scan results, evidence provenance, provider errors and coverage limitations.
- [ ] Add isolated live-account validation for AWS, Azure and GCP; do not claim live validation until actually run.
- [ ] Add on-prem inventory connectors only after the cloud MVP is verified; this is not a blocker for the initial cloud MVP.

### 2. Dependency Mapping
- [x] Evidence-based dependency engine foundation using explicit resource references.
- [ ] Feed persisted live cloud assets into the dependency engine.
- [ ] Persist dependency nodes, edges, unresolved references and provenance per tenant/scan.
- [ ] Add stable typed API response contracts and dashboard topology visualization.
- [ ] Test cross-provider references, missing metadata, cycles and large graphs.
- [ ] Clearly distinguish observed relationships from inferred or unknown relationships.

### 3. Infrastructure Risk & Security Assessment
- [x] Deterministic evidence-carrying risk engine foundation.
- [x] Initial industry assessment overlays exist.
- [ ] Run assessment against persisted live cloud inventory and tenant policy profiles.
- [ ] Add configurable severity, prioritization and risk acceptance workflow with audit evidence.
- [ ] Add policy/control coverage and evidence drill-down in API and dashboard.
- [ ] Test false positives, missing evidence, provider-specific controls and tenant boundaries.
- [ ] Avoid certification or absolute-security claims.

### 4. Backup & Disaster Recovery Assessment
- [x] Backup posture analyzer foundation; current checks are evidence-based and do not claim restore success.
- [x] PostgreSQL backup/restore and PITR foundations exist in scripts, docs and tests.
- [ ] Integrate live AWS/Azure/GCP backup metadata into tenant-scoped scans.
- [ ] Persist backup coverage, retention, encryption, recovery-point health and evidence.
- [ ] Add customer-defined RPO/RTO targets and report gaps without inventing recovery guarantees.
- [ ] Run authorized restore/PITR drills in isolated environments and record actual results.
- [ ] Add Azure and GCP recovery validation; do not claim provider recovery readiness without tests.

### 5. Infrastructure Dashboard & Reporting
- [x] Early React + TypeScript + Vite console exists and connects to demo API routes.
- [x] CSV export route is documented as present.
- [ ] Replace synthetic-only scan creation with authorized live scan workflow after authorization controls are complete.
- [ ] Add typed UI views for asset inventory, dependency topology, risk findings and backup/DR posture.
- [ ] Add scan history, status, progress, errors and retry visibility.
- [ ] Verify PDF export end-to-end; implement it if missing or incomplete.
- [ ] Add tenant/user administration, access-denied states, accessibility and browser security hardening.
- [ ] Complete frontend typecheck, production build and API integration tests.

## Shared platform and enterprise-readiness work

### A. PostgreSQL runtime and data isolation
- [x] PostgreSQL runtime path for the FastAPI demo API is present in phase 20.
- [x] Migration 007 adds RLS-protected demo API tables; a PostgreSQL tenant-isolation integration test exists.
- [ ] Audit every database connection path and every use of transaction-local `app.tenant_id`.
- [ ] Inventory all tenant-owned tables and verify ENABLE + FORCE RLS, correct policies, grants and safe ownership for each table.
- [ ] Move cloud scan jobs, scan results, assets, dependencies, findings and audit events onto durable tenant-scoped PostgreSQL repositories where not already done.
- [ ] Verify transaction boundaries, connection reuse/pooling, rollback and tenant-context cleanup under concurrency.
- [ ] Test direct SQL access, missing tenant context, malformed tenant IDs and cross-tenant reads/writes.
- [ ] Add production migration orchestration, schema-version checks and rollback/forward-recovery procedures.
- [ ] Confirm restricted application role cannot bypass RLS; document privileged maintenance role separately.

### B. Identity, authentication and authorization
- [x] API-key tenant authentication and Owner/Admin/Analyst/Viewer RBAC foundations exist.
- [x] OIDC/PKCE and callback-binding security primitives exist in the stacked development branches.
- [ ] Complete OIDC provider configuration, authorization-code exchange, PKCE verification and token validation.
- [ ] Bind browser sessions securely; issue, rotate, expire and revoke short-lived sessions.
- [ ] Integrate OIDC sessions into FastAPI authentication and all protected routes.
- [ ] Enforce tenant membership and per-user RBAC consistently across APIs, jobs and reports.
- [ ] Add MFA policy integration, account lifecycle, invitation, deactivation and session revocation.
- [ ] Add security tests for issuer/audience/nonce/state, redirect substitution, replay, CSRF and privilege escalation.

### C. Background processing and operations
- [ ] Implement durable scan job lifecycle: enqueue, claim, heartbeat, progress, retry, cancellation and terminal failure.
- [ ] Add persistent scheduling and recovery of jobs after worker restart.
- [ ] Add distributed rate limiting and concurrency limits.
- [ ] Add structured logs, metrics, tracing, health/readiness checks and alerting.
- [ ] Add managed secret references, key rotation and operational access controls.
- [ ] Harden Docker and deployment configuration, TLS, CORS, CSP and environment validation.
- [ ] Run performance/load tests and document supported concurrency and resource limits.

### D. Security, audit and release gates
- [ ] Verify durable audit coverage for authentication, authorization, scan lifecycle, policy changes and report access.
- [ ] Verify audit integrity and retention in the actual runtime path, not only helper modules.
- [ ] Run dependency/security scans, API authorization tests and connector mutation-safety review.
- [ ] Conduct independent security review before production customer data.
- [ ] Complete backup/restore and disaster-recovery drills in the intended deployment topology.
- [ ] Validate production deployment, monitoring, incident response and recovery procedures.

## Recommended implementation order

1. **Repository and security audit:** trace database connections, tenant context, all tables/RLS policies, API routes, auth and tests.
2. **Durable PostgreSQL integration:** complete persistence and tenant isolation for real scan jobs and all five service outputs.
3. **Authorized cloud-discovery API:** tenant-bound authorization records, server-side credentials, provider identity verification and audit.
4. **Live scan orchestration:** durable workers, retries, cancellation and recovery.
5. **Service integration:** dependency mapping, risk assessment and backup/DR over persisted live inventory.
6. **Dashboard and reporting:** typed views, scan history, topology and verified PDF/CSV exports.
7. **Identity completion:** OIDC sessions, MFA, membership, per-user RBAC and lifecycle.
8. **Production validation:** cloud-account tests, security review, load tests, backup/restore drills and deployment gates.

## Rules for contributors and coding agents

- Work only on `enterprise-readiness/phase-20-postgres-runtime` or a clearly named child feature branch.
- Never modify or merge into Main without explicit owner approval.
- Read existing code before changing it. Reuse working modules; do not duplicate or replace architecture without a demonstrated need.
- No secrets, customer credentials or real tokens in source control, fixtures, logs or chat.
- Keep the product read-only: no exploitation, remediation, deletion, restart or recovery actions against customer infrastructure.
- Cloud scans require written customer authorization, explicit scope and server-side least-privilege credentials.
- Add or update tests with every implementation change. Report tests as **written**, **executed**, or **passed** accurately.
- Distinguish code implementation, automated test validation, live-provider validation and production readiness. These are separate claims.
- Complete one task at a time; do not mark a task complete until its acceptance tests pass.
- Do not claim 100% security, certification or successful recovery without independent evidence.

## Current baseline

This backlog is grounded in the phase-20 branch's README and architecture/connector/frontend documentation. It is a work register, not a substitute for a source-level audit. Each checkbox must be revalidated against the current code before implementation.
