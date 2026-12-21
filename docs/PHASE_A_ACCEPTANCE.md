# Phase A — functional verification record

## Scope

Phase A is the repository-level functional verification stage. It checks the automated contracts and documents what cannot be proven without external customer infrastructure.

## Main-branch CI evidence

The post-merge workflow for commit `ccd81cab4fff8ef43376e398c431d2952acf440a` completed successfully:

- Python automated test job — passed.
- PostgreSQL integration job — passed, including migrations, restricted runtime role, persistence/RLS checks and database backup/restore drill.
- Encrypted cross-container disaster-recovery drill — passed.
- Frontend TypeScript check and production build — passed.
- Docker image build, Enterprise Compose validation and Prometheus/Alertmanager configuration validation — passed.
- Project source archive — generated and uploaded.
- Live ASI:One provider smoke test — skipped because the workflow only runs it when `ASI_ONE_API_KEY` is configured.

Workflow: https://github.com/ahadvu436-maker/ZentraX-Discovery/actions/runs/50816331485

## Functional areas covered by repository tests

| Area | Automated coverage present | External acceptance still needed |
|---|---|---|
| AWS discovery | Collector, scope/account validation, normalization, scan service and API/worker tests | Authorized AWS test account and real IAM role assumption |
| Azure discovery | Collector and API/worker tests | Authorized subscription and service-principal round-trip |
| GCP discovery | Collector and API/worker tests | Authorized project and service-account round-trip |
| Dependency mapping | Explicit-reference mapper and persisted scan tests | Compare graph against a known customer topology |
| Risk assessment | Evidence-backed deterministic rule and security tests | Security specialist review of finding quality and false positives |
| Backup assessment | Evidence-based configuration checks and report tests | Provider-native recovery-point validation and separately approved restore drills |
| Dashboard/reports | Frontend build/typecheck and backend report tests | Browser-based acceptance against a deployed staging API |
| PostgreSQL/tenant isolation | PostgreSQL persistence, RLS, authorization and restore integration tests | Concurrent tenant isolation test on production-equivalent infrastructure |
| OIDC/SSO | PKCE/session/browser-binding unit tests and database migrations | Real IdP login, MFA policy, logout, role lifecycle and browser acceptance |

## Required staging acceptance

Run only with written authorization and dedicated test tenants. Use read-only cloud identities and narrow scopes. Record the approver, provider, scope, UTC time, job/scan IDs, expected resource count, observed count, provider errors, report checksums and pass/fail outcome. Do not record secret values.

1. Verify each provider identity and exact account/subscription/project scope before inventory collection.
2. Verify partial API failures are visible and do not become false claims of complete inventory.
3. Verify persisted assets, dependencies, findings, backup evidence and reports survive API/worker restart.
4. Verify a second tenant cannot read or export another tenant's scan, job, grant or report.
5. Revoke each cloud grant and verify subsequent scans fail closed.
6. Complete a real OIDC round-trip with pre-provisioned users and verify role restrictions, browser binding, logout and session expiry.
7. Terminate a worker during a test job and verify lease recovery without duplicate completed results.
8. Trigger a controlled alert and verify the intended Alertmanager receiver receives firing and resolved notifications.
9. Execute a production-equivalent backup restore and key-recovery exercise.
10. Complete independent security review, penetration testing and load testing before customer production.

## Release decision

A green CI run is necessary but not sufficient for production. Do not mark the product production-ready until all external acceptance items above are evidenced and reviewed. No production deployment is performed by this verification branch.
