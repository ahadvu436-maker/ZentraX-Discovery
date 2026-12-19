# ZentraX Discovery Threat Model (Initial)

## Scope

This is an initial engineering threat model for the read-only Discovery MVP. It is not an independent security assessment, penetration test, or certification. Revisit it whenever data flows, providers, identity, or deployment boundaries change.

## Assets to protect

- Customer cloud inventory, resource identifiers, topology and security findings.
- Tenant identity, user identity, authorization references and approved scan scopes.
- Cloud credential references and runtime credentials.
- Scan results, reports, audit events and encryption keys.
- Service availability and integrity of scan execution.

## Trust boundaries

1. Customer operator to ZentraX API.
2. Tenant A to tenant B data boundary.
3. API process to database.
4. API/worker to AWS, Azure and GCP control-plane APIs.
5. Application runtime to secret manager / credential provider.
6. Build pipeline and dependency supply chain to released artifacts.
7. On-prem customer network to any future opt-in collector.

## Primary threats and required controls

| Threat | Required control | Current status |
|---|---|---|
| Cross-tenant data disclosure | Tenant-scoped queries, PostgreSQL RLS, adversarial tests | SQLite tenant filters tested; PostgreSQL runtime not integrated or verified |
| Unauthorized discovery | Written authorization record, exact account/subscription/project scope, server-side identity validation | Scope validation exists in provider collectors; authorization record is not yet enforced end-to-end |
| Excessive cloud permissions | Provider-specific read-only custom roles and permission review | Permission guidance exists; AWS policy uses broad resource scope and needs review |
| Credential theft | Managed secret store, workload identity, rotation, no credential request-body fields | SDK credential chains are used; managed secret lifecycle not integrated |
| Malicious or compromised dependency | Dependency audit, pinned/controlled dependencies, SBOM and review | Security workflow being introduced; versions are not fully pinned |
| API abuse | Authentication, RBAC, bounded request sizes, distributed rate limits | API key/RBAC and process-local limiter exist; distributed limiter absent |
| Audit tampering | Append-only durable storage, hash chaining, external key custody | Hash helper exists; database audit events are not yet chained or immutable |
| Incomplete collection misread as complete | Coverage metadata, collection errors, timestamps, explicit limitations | Partial error/limitation reporting exists in provider collectors |
| Unsafe action against customer systems | Read-only APIs, no mutation methods, explicit opt-in scope | Current collector design is read-only; no remediation or recovery actions |
| Build pipeline compromise | Least-privilege CI token, pinned actions, protected release process | CI uses read-only contents permission; action pinning and release controls remain |

## Abuse cases to test

- Tenant A attempts to read, export, modify or infer Tenant B's scans and reports.
- A caller changes an account, subscription, project or region outside the approved scope.
- A provider credential resolves to a different identity than the authorized scope.
- A provider API returns partial pages, throttling, malformed data or permission errors.
- A scan is retried, cancelled or executed concurrently.
- Logs, error messages or reports accidentally expose secrets or another tenant's data.
- A database connection is reused without resetting tenant context.
- A worker processes a job with a stale or revoked credential reference.

## Release blockers

- PostgreSQL runtime integration and RLS tests using a non-owner database role.
- OIDC/SSO, MFA and per-user identity lifecycle.
- Durable audit integrity and managed key/secret rotation.
- Distributed rate limiting and worker isolation.
- Live provider tests in dedicated, explicitly authorized accounts.
- On-prem connector security review before implementation or customer use.
- SAST, dependency, secret, container and DAST results reviewed and remediated.
- Independent penetration test and documented residual-risk acceptance.
- Staging backup/restore, monitoring and rollback demonstration.

## Safety rule

Never run a live discovery scan against a customer account or network without explicit written authorization, a documented scope, approved read-only credentials and an agreed test window. A successful unit test does not establish production safety.
