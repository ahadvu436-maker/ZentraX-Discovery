# Security hardening and pilot acceptance gates

This document is an implementation and verification checklist, not a claim of certification or production security.

## Automated checks added

- CodeQL Advanced Security analysis for Python and JavaScript/TypeScript on pushes, pull requests and a weekly schedule, using the extended and quality query suites.
- Dependabot proposals for Python, frontend npm dependencies and GitHub Actions.
- Dependency Review is not currently enabled: the first workflow attempt failed because GitHub Dependency Graph is disabled for this repository. Enable Dependency Graph under repository Settings → Security analysis before adding a blocking Dependency Review gate. No dependency-vulnerability conclusion is inferred from that failed run.

The existing Bandit, pip-audit and Gitleaks workflow remains in place. A green workflow means only that the configured checks completed successfully for that revision.

## Required controls before a customer pilot

### Identity and authorization
- Enforce MFA in the configured identity provider and verify the policy with real OIDC login.
- Verify every API route has an explicit authentication and tenant/role authorization decision; deny by default.
- Test owner/admin/member boundaries, session expiry, revocation, CSRF and browser binding.
- Verify tenant isolation using concurrent requests and jobs against a staging PostgreSQL instance.

### API and network
- Put the API behind a managed WAF/API gateway or shared distributed rate limiter. Do not treat process-local limits as distributed protection.
- Configure strict CORS allowlists, trusted-proxy settings, request-size/time limits and TLS at the public ingress.
- Keep metrics, database, worker and administrative endpoints private; never expose Prometheus or internal worker metrics publicly.

### Secrets, encryption and audit
- Store credentials only in a managed secret manager; grant workloads access only to exact secret references.
- Establish a managed KMS-backed key lifecycle, rotation, revocation and recovery procedure. Application field encryption helpers alone do not provide database-wide encryption or key management.
- Enable database/storage encryption at rest and TLS in transit.
- Export audit events to an independently controlled immutable/WORM destination; periodically verify the hash chain and retention.
- Ensure logs redact credentials, tokens, connection strings and sensitive customer inventory.

### Runtime resilience
- Test worker termination, lease expiry, retry, cancellation and duplicate delivery against staging.
- Validate PostgreSQL pool limits, backup/PITR restore, disaster recovery and alert delivery.
- Run load and concurrency tests with production-like limits.

### Independent assurance
- Complete an independent penetration test and remediate all Critical/High findings.
- Repeat scans after fixes and retain dated evidence, scope, tool versions and commit SHA.
- Obtain written customer authorization and a narrowly scoped read-only cloud grant before any live discovery.

## Explicit non-claims

- CodeQL, Bandit, dependency audit and secret scanning are not penetration tests.
- CI mocks are not proof of live AWS, Azure or GCP compatibility.
- A passing staging preflight does not prove that staging services are deployed or reachable.
- This repository does not automatically enforce MFA, provide a distributed rate limiter, orchestrate secret rotation, or create external WORM audit retention merely by enabling these workflows.
- No security certification or guarantee of zero vulnerabilities is implied.
