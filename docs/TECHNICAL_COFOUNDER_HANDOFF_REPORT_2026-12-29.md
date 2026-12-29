# ZentraX Discovery — Technical Co-founder Handover Report

**Report date:** 2026-12-29  
**Repository:** https://github.com/ahadvu436-maker/ZentraX-Discovery  
**Inspected branch:** `main`  
**Inspected main commit:** `d9f0d294980f88955d82c892a33dd740c8e36c27` (2026-12-27)  
**Report status:** Repository-based handover snapshot; not an independent audit, certification, or production-readiness approval.

## 1. Executive summary

ZentraX Discovery is a read-only, authorization-first cloud infrastructure discovery and resilience-assessment product. The repository contains a substantial MVP implementation spanning AWS, Azure and GCP collector adapters, tenant-scoped PostgreSQL persistence and row-level security, cloud authorization grants, durable scan jobs, dependency/risk/backup analysis, CSV/PDF reporting, OIDC/PKCE sessions, monitoring configuration, and an early-access dashboard.

**Current maturity:** advanced MVP / pre-customer-staging validation. The codebase and automated test scaffolding are substantial, but live customer-cloud acceptance, real identity-provider/MFA acceptance, operational alert delivery, production-equivalent multi-tenant concurrency, measured RPO/RTO, independent security review and customer acceptance are not evidenced as complete. Do not describe the product as production-ready, certified, or proven in live AWS/Azure/GCP accounts.

The README in `main` states that automated Python, PostgreSQL/RLS, backup/restore, encrypted DR, frontend build, container/Compose and monitoring-configuration checks have passed. The staging runbook explicitly says that these checks do not prove live cloud, SSO, SMTP, or customer acceptance.

## 2. Product scope and intended workflow

### Core MVP services

1. **Cloud asset discovery:** customer-authorized, read-only inventory collection from AWS, Azure and GCP.
2. **Dependency mapping:** relationships derived from explicit provider resource references; unresolved references remain unresolved rather than guessed.
3. **Infrastructure risk assessment:** deterministic, evidence-backed rules and findings.
4. **Backup and disaster-recovery posture assessment:** evidence about backup configuration and posture; configuration is not proof that a restore will succeed.
5. **Dashboard and reporting:** tenant-scoped scan inventory, dependency/risk/backup analysis and CSV/PDF evidence exports.

### Main API workflow documented in README

- `POST /api/v1/cloud-discovery/grants` — create an owner-authorized read-only grant.
- `GET /api/v1/cloud-discovery/grants` and `DELETE /api/v1/cloud-discovery/grants/{grant_id}` — inspect/revoke grants.
- `POST /api/v1/cloud-discovery` — enqueue an AWS/Azure/GCP scan.
- `GET /api/v1/cloud-discovery/scans` and `GET /api/v1/cloud-discovery/scans/{scan_id}` — retrieve tenant-scoped job state and evidence.
- `GET /api/v1/cloud-discovery/scans/{scan_id}/analysis/{dependencies|backup|risks}` — retrieve assessments.
- `GET /api/v1/cloud-discovery/scans/{scan_id}/report.{csv|pdf}` — export persisted scan evidence.

The legacy `/api/v1/scans` route uses synthetic demo data. It must never be presented as a live cloud scan.

## 3. Implemented repository capabilities

The following are documented in the current `main` README and deployment documentation. Their presence in the repository is not equivalent to successful live customer acceptance.

### Cloud discovery and authorization
- AWS, Azure and GCP read-only collector adapters with provider/account scope validation, provider error reporting and coverage limitations.
- Customer-approved cloud grants and server-side credential references; browser/API scan payloads are not intended to carry cloud secrets.
- Provider-specific identity binding and secret-reference patterns documented for AWS, Azure and GCP.
- Per-request cloud-provider timeouts and safe partial-result error handling; the latest main commit message records validated timeout protection and regression coverage.

### Persistence, tenancy and job processing
- PostgreSQL-backed scan jobs, inventory, dependencies, findings, assessment evidence and reports.
- Database migrations and tenant row-level security (RLS).
- Durable PostgreSQL job claiming, leases/recovery and a separate worker process.
- Tenant context is applied to worker transactions; the deployment guide describes row-lock / `SKIP LOCKED` coordination and explicit worker tenant allowlists.
- Tenant membership deactivation and session-revocation controls are represented in merged implementation history.

### Identity and security controls
- OIDC authorization-code + PKCE foundation, browser-bound state, server-side opaque sessions and database-backed tenant membership roles.
- MFA evidence/policy enforcement logic and session lifecycle controls are implemented in code; real IdP/MFA acceptance remains open.
- Versioned, peppered HMAC-SHA256 tenant API-key digest mappings; legacy unkeyed SHA-256 mappings are rejected.
- Append-only / tamper-evident audit capabilities and documented security boundaries.
- CodeQL, dependency/security scanning and hardening workflows have been added to the repository history.

### Backup, recovery and observability
- PostgreSQL backup/restore and encrypted cross-container DR test scaffolding.
- WAL/PITR and backup/key lifecycle helper work is represented in merged PR history.
- Prometheus and Alertmanager configuration, alert rules and internal-only metrics exposure.
- Compose deployment includes API, worker, Prometheus and Alertmanager configuration.
- Configuration validation and staging acceptance runbooks are documented.

### Frontend and ZX-ASI
- Early-access Discovery dashboard for scan inventory, risk, dependency and backup analysis.
- Cloud authorization grant management UI work; PR #85 is merged.
- ZX-ASI work in merged PRs includes defensive telemetry detection, tenant-authorized telemetry persistence, behavioral analytics/attack-path simulation, tenant-authenticated threat-intelligence matching and explainable incident correlation.
- README describes ZX-ASI as advisory/read-only analysis over persisted scan evidence. Historical cross-scan comparison and live remediation are not part of the documented integration.

## 4. Repository and pull-request snapshot

The GitHub repository was inspected on 2026-12-29. The current main commit identified by recent commit history is:

- `d9f0d294980f88955d82c892a33dd740c8e36c27` — “fix: bound cloud provider request timeouts” (2026-12-27). Its commit message records provider timeout protection, safe failure classification, Docker runtime database path, startup preflight and AWS Backup error-path regression coverage.

### Important merged work (selected examples)

- PR #47 — complete MVP on Phase-20 PostgreSQL runtime.
- PRs #25–#42 — cloud authorization, persisted grants, durable jobs, audit chain/anchors, backup/restore/PITR, encrypted DR and recovery hardening.
- PR #45 — PostgreSQL runtime persistence and tenant RLS.
- PRs #48–#51 — readiness documentation, staging acceptance/preflight and security automation.
- PRs #56–#59 — CodeQL/dependency security gates, membership deactivation/session revocation, MFA evidence and Zero Trust response boundary hardening.
- PR #75 — delivery register reconciliation.
- PRs #77, #80–#84 — ZX-ASI Discovery integration and defensive analytics/intelligence capabilities.
- PR #85 — integrate tenant cloud authorization grants into current Discovery UI.
- PR #86–#87 — controlled design-partner pilot and USA/Bangladesh launch planning.
- PR #95 — validate SSO redirect base URL.
- PR #96 — bound cloud-provider request timeouts.

### Open or not yet independently cleared items observed

- **PR #93 — Fix AWS RDS encryption evidence detection:** open; no submitted human review was returned by the review query. Prior project test notes report targeted 12 passed / 1 skipped, broader 25 passed / 1 skipped, and full Python 384 passed / 12 skipped / 6 subtests for the relevant historical test run. These are historical notes, not a fresh run in this report.
- **PR #94 — Fix AWS RDS encryption risk detection:** open; no submitted human review was returned by the review query.
- **PR #92 — [WIP] ZX-ASI defensive intelligence, incident cases and approval control plane:** open; review history returned automated GitHub Advanced Security comments only. Treat as work in progress, not accepted main functionality.
- **PR #76 — frontend cloud authorization grant management:** open in addition to merged PR #85; inspect whether it is superseded, redundant or contains distinct remaining work before taking action.
- **PRs #97–#105:** open Dependabot updates for GitHub Actions, Python and frontend dependencies (including Vite/plugin React/React types, FastAPI, Pydantic, Uvicorn and Azure Resource Graph). They require compatibility review and CI; do not bulk-merge major-version updates.
- Older open PRs also exist (#2–#23, #43–#44 and others). Several appear to be early implementation branches whose work may have been superseded by later merged phases. The technical co-founder should classify each as superseded, still needed, or safely closable after comparing its diff with `main`. Do not merge them just because they are open.

The repository's combined-status lookup for the inspected main SHA returned no status entries in the connector response. The README documents successful main-branch automated checks, but the absence of returned status entries here means this report does not independently certify a fresh green check run.

## 5. Verification evidence and limitations

### Evidence described by repository documentation
- Python tests and PostgreSQL/RLS integration tests.
- Backup/restore and encrypted cross-container DR checks.
- Frontend typecheck/build.
- Container/Compose and monitoring-configuration checks.
- Provider adapter tests with mocked clients.
- Configuration preflight scripts and staging acceptance procedures.

### Historical test notes available from project work (not re-run for this report)
- Main Python suite previously reported: 384 passed, 12 skipped, 6 subtests.
- AWS RDS encryption PR test notes: targeted 12 passed / 1 skipped; broader 25 passed / 1 skipped.
- Docker SQLite-path task previously reported a successful image build/health check and 4 DB/RLS tests passing. This is a local task record, not evidence of production PostgreSQL operation.
- A CodeQL finding was previously reported for possible clear-text Sensitive Manager ARN logging in `scripts/managed_key_rotation_preflight.py`. A local redaction fix was tested (4 tests; a separate full-suite run was reported as 382 passed / 12 skipped / 6 subtests), but the project notes said it had not yet been committed/PR'd. Verify current main and CodeQL results before treating this as resolved.

### Not proven by automated tests or repository configuration
- Live AWS, Azure and GCP customer-account discovery with approved real identities.
- Exhaustive provider inventory; collectors are scoped vertical slices and unsupported services/coverage limits must be disclosed.
- Real OIDC/SSO provider round-trip, MFA policy, user deactivation and identity lifecycle acceptance.
- Two-tenant isolation under concurrent API and worker load in deployed staging.
- Worker termination/retry/cancellation/recovery acceptance under real process failures.
- SMTP/Alertmanager notification delivery to an actual on-call destination.
- Production TLS, managed-secret integration, key rotation operations and external immutable audit retention.
- WAF/distributed rate limiting and external network exposure review.
- Independent penetration/security review and load/soak testing.
- Measured customer RPO/RTO from a controlled restore in a target-like environment.
- Customer acceptance, operational ownership and paid pilot delivery.

## 6. Remaining work — prioritized

### P0 — repository integrity and security closure
1. Review PR #93 and #94, reconcile AWS RDS encryption evidence/risk classification, and ensure tests cover encrypted and unencrypted assets without false negatives.
2. Re-check the Sensitive Manager ARN logging CodeQL finding and commit/PR any required redaction fix if still present.
3. Audit every open PR against current main; identify stale/superseded branches, especially #2–#23, #43–#44 and #76.
4. Review Dependabot PRs individually for breaking changes, supported runtime versions, lockfile consistency and full CI.
5. Confirm required branch protection/review/check settings and produce a reproducible CI evidence bundle.

### P1 — staging acceptance (before any customer pilot)
1. Build a dedicated non-production staging environment with TLS PostgreSQL, managed secrets and explicit tenant allowlist.
2. Run AWS live read-only discovery first, with written authorization, narrow resource scope and a dedicated test identity; compare collected assets with provider inventory.
3. Execute separate Azure and GCP live acceptance before marketing either as validated live integrations.
4. Run two-tenant cross-access tests for grants, jobs, findings, analysis and CSV/PDF exports under concurrent API and worker load.
5. Complete real IdP browser login, PKCE/state/nonce, MFA policy, RBAC, session expiry/revocation and user lifecycle tests.
6. Terminate worker processes during controlled jobs; verify lease expiry/recovery, cancellation, no duplicate completion and tenant boundaries.
7. Trigger Alertmanager test alerts and verify firing and resolved notifications reach the actual receiver.
8. Restore a staging database from backup, recover keys, verify RLS/data/report/audit continuity, and measure RPO/RTO.
9. Verify frontend Amplify build configuration, API base URL, TLS, CORS, cookie settings, health checks and OIDC redirect configuration. The frontend's Vite API base URL is build-time/browser-visible configuration; do not place secrets there.

### P2 — independent technical validation and customer readiness
1. Independent architecture/code review covering tenancy, authorization, cloud IAM, secrets, audit, API exposure and dependency risks.
2. Independent penetration test and remediation of all Critical/High findings.
3. Representative load/soak tests, cloud API throttling tests and PostgreSQL connection/worker capacity sizing.
4. Data retention/deletion, incident response, support escalation, operational ownership and customer onboarding runbooks.
5. Complete a customer-authorized design-partner pilot and obtain written acceptance before making production-readiness claims.

## 7. Recommended technical co-founder mandate

The technical co-founder should own the engineering validation and delivery process, not simply add features.

**First 2 weeks**
- Reproduce the current main build and test suite from a clean environment.
- Produce a branch/PR disposition report and close stale-work ambiguity.
- Review architecture, data flows, cloud identity, tenancy/RLS, authentication and secrets.
- Resolve P0 security and correctness issues with reviewable PRs.

**Weeks 3–4**
- Establish staging infrastructure and evidence capture.
- Complete AWS live discovery and two-tenant acceptance.
- Complete OIDC/MFA, worker recovery and alert-delivery drills.
- Produce an independent technical risk register with severity, owner, evidence and target date.

**After those gates**
- Complete Azure/GCP acceptance, load testing, backup restore/RPO/RTO, independent security testing and pilot acceptance.
- Recommend go/no-go with evidence. No deployment or customer scan should proceed without explicit founder/customer authorization and written scope.

### Required handover deliverables from the technical co-founder
- Architecture and threat-model review.
- PR/branch disposition list.
- Reproducible CI/test evidence and SBOM/dependency risk summary.
- Live cloud acceptance evidence for each provider.
- Tenant-isolation and OIDC/MFA test evidence.
- Worker resilience and alert-delivery evidence.
- Backup restore evidence with measured RPO/RTO.
- Independent security findings and remediation proof.
- Written go/no-go recommendation.

## 8. Safety, scope and release constraints

- Discovery is read-only and authorization-first. It must not exploit, remediate, modify, delete, restart, fail over or restore customer resources.
- Obtain written customer authorization that specifies provider, tenant, account/subscription/project, resource scope, API permissions, time window, data handling and approver.
- Use least-privilege identities and managed secret stores. Never put cloud credentials, API keys, tokens or private keys in chat, source control, frontend code, tickets or test evidence.
- Do not describe the synthetic legacy scan endpoint as a real cloud scan.
- Do not infer that an asset is absent when a collector lacks coverage or reports partial errors.
- Backup configuration is not proof of recoverability; only a measured restore drill provides recovery evidence.
- Zero Trust is an architecture approach, not a certification and not a guarantee of 100% security.
- **No live deployment, live customer scan, merge, or production promotion is authorized by this report.** Follow the existing founder approval gate and customer written authorization. The current project constraint is to obtain Alex's main-branch technical feedback before live deployment.

## 9. Key repository references

- Main README: https://github.com/ahadvu436-maker/ZentraX-Discovery/blob/main/README.md
- Enterprise runtime deployment: https://github.com/ahadvu436-maker/ZentraX-Discovery/blob/main/docs/ENTERPRISE_RUNTIME_DEPLOYMENT.md
- Staging preflight: https://github.com/ahadvu436-maker/ZentraX-Discovery/blob/main/docs/STAGING_PREFLIGHT.md
- Staging acceptance runbook: https://github.com/ahadvu436-maker/ZentraX-Discovery/blob/main/docs/STAGING_ACCEPTANCE_RUNBOOK.md
- Dual-market launch plan: https://github.com/ahadvu436-maker/ZentraX-Discovery/blob/main/docs/DUAL_MARKET_LAUNCH_EXECUTION.md
- Main branch: https://github.com/ahadvu436-maker/ZentraX-Discovery/tree/main
- Open PR #93: https://github.com/ahadvu436-maker/ZentraX-Discovery/pull/93
- Open PR #94: https://github.com/ahadvu436-maker/ZentraX-Discovery/pull/94
- Open PR #92: https://github.com/ahadvu436-maker/ZentraX-Discovery/pull/92
- Open PR #76: https://github.com/ahadvu436-maker/ZentraX-Discovery/pull/76

---

**Prepared for:** prospective Technical Co-founder / CTO  
**Prepared by:** ZentraX Discovery founder handover notes  
**Important:** This report is a repository and historical-work snapshot. The incoming technical co-founder must reproduce tests and validate all live gates before accepting any readiness claim.

## 10. Continuation checkpoint — 2026-12-29 (RDS encryption review)

A follow-up repository review was performed after this handover report was first created.

### Current main finding
- The main version of risk_analysis/engine.py still checks only metadata["encrypted"] is False.
- The AWS RDS collector normalizes the provider's StorageEncrypted value as storage_encrypted; therefore RDS encryption evidence can currently be missed by the risk engine.
- This is a concrete correctness gap in the current main branch, not proof of a live customer exposure.

### PR #93 versus PR #94
- **PR #93** (fix/rds-encryption-evidence-mismatch, head da34b2759fe7598b607611d0ce4e8183ec1cc791) is the stronger candidate. It recognizes explicit false values in either storage_encrypted or encrypted, preserves the exact evidence key, and adds tests for true, false, unknown, missing evidence, collector-to-engine behavior, and PostgreSQL persistence.
- **PR #94** (fix/aws-rds-encryption-risk, head 769d4b0f3e2bdf195cf3b235211518bd853b5ee8) addresses the same core defect but its field-selection logic can miss a false storage_encrypted value when an encrypted key exists with a null value. Its regression coverage is narrower than #93.
- Both PRs modify the same risk-analysis and test files. Do not merge both. Treat #93 as the preferred candidate and #94 as overlapping work to disposition after the candidate is fully validated.

### Verification status at checkpoint
- Both PRs have no submitted human review and no inline review threads.
- Their GitHub Actions runs (Tests, Security checks, CodeQL, Staging preflight) are completed with conclusion action_required; no successful job evidence was returned. Amplify preview comments show Ready, but a frontend preview is not backend test evidence.
- PR #93's description reports local compile/diff checks and smoke assertions, but targeted pytest and PostgreSQL integration were not run because pytest/DSNs were unavailable.
- PR #94's description likewise reports direct assertions and compile checks, but targeted pytest was not run and CI jobs were not executed.

### Next engineering action
1. Obtain a reproducible CI run for PR #93, including the targeted risk, AWS collector, and PostgreSQL persistence tests.
2. Confirm the test matrix covers encrypted=true, encrypted=false, unknown/null, missing, and mixed legacy/canonical evidence keys.
3. Resolve any failing tests and request independent human review.
4. Only after the checks and review pass, ask the founder for explicit merge approval. Close or supersede #94 only after confirming no unique changes are lost.
5. Keep all live cloud scans, deployments and customer operations blocked until written authorization and the existing staging gates are satisfied.

**Decision at this checkpoint:** PR #93 is the preferred validation candidate; no PR was merged, no branch was closed, and no deployment or live scan was performed.

## 11. Engineering progress — PR #93 regression coverage (2026-12-29)

- Added two focused regression tests to the existing PR #93 branch in tests/test_risk_analysis_security.py:
  - canonical AWS RDS storage_encrypted=false must remain a finding even if the legacy encrypted field says true;
  - legacy encrypted=false evidence must continue to produce an UNENCRYPTED_ASSET finding.
- Commit: 9a1ceb3b36e24522ff5619616db61fef4415942a.
- Five isolated assertions against the PR #93 risk-engine logic passed, covering canonical false with conflicting legacy true, legacy false, true, unknown/null, and missing evidence.
- This was an isolated logic check, not execution of the repository pytest suite. The latest commit had no workflow runs returned for pull_request or push; earlier PR #93 workflow attempts had action_required and zero jobs. Full pytest and PostgreSQL integration remain unverified.
- PR #93 remains open; main was not changed. No merge, deployment, or live cloud scan was performed.
