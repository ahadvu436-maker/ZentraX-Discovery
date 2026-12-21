# Security Core — implemented controls and limits

This document separates controls implemented in the codebase from production controls that still require deployment and independent validation. It is not a security certification.

## Authentication and authorization

- API-key authentication resolves a tenant from a stored SHA-256 key hash and fails closed for missing/invalid mappings.
- OIDC authorization-code login uses PKCE S256, issuer discovery, ID-token validation against trusted JWKS, one-use state, a browser-binding cookie and opaque server-side PostgreSQL sessions.
- OIDC users must be pre-provisioned and linked to the configured issuer and stable subject. Login does not create users or grant roles.
- Tenant membership roles are database-backed. Role changes are restricted (only an owner can assign owner; last owner cannot be demoted) and appended to the tenant audit chain.
- The current OIDC deployment supports one configured issuer and tenant per deployment. MFA enforcement, invitation/deactivation workflows and full identity lifecycle remain deployment/product gates.
- Cloud grant creation is owner/security-configuration restricted. Grants are tenant-scoped, provider/scope validated and read-only.

See [OIDC_SESSION_SETUP.md](OIDC_SESSION_SETUP.md) for configuration and browser protections.

## Tenant isolation and persistence

- PostgreSQL migrations 001–012 define runtime tables, tenant membership, cloud jobs, persisted assessments, OIDC sessions and browser-state binding.
- Runtime operations set transaction-local tenant context; tenant-owned tables use row-level security. CI provisions a restricted runtime role and verifies tenant isolation and persistence.
- CI also performs PostgreSQL backup/restore and encrypted cross-container disaster-recovery drills.
- These tests do not replace concurrency testing against the exact production database, network, backup destination and key-management configuration.

## Cloud credentials and scope

- The browser and scan request carry an opaque grant ID, not cloud secrets.
- Tenant/provider credential bindings resolve secret references server-side from AWS Secrets Manager.
- AWS uses STS AssumeRole with an external ID; Azure uses a service principal; GCP uses a service account and read-only Cloud Asset Inventory scope.
- Provider access is limited by customer-side IAM/RBAC and the approved account, subscription, project and region scope. Review the current provider permission guides before enabling a grant.
- The collectors are partial inventory adapters. Collection errors and coverage limitations must be reviewed; absence from results is not proof of absence.

## Audit, encryption and rate limits

- PostgreSQL audit events use an append-only database control and hash-chain verification; external immutable/WORM anchoring is a separate deployment control.
- Fernet field encryption helpers are available, but they do not by themselves provide database-wide encryption-at-rest or a managed key lifecycle.
- API process-local rate limiting is not a distributed production rate limiter. Use a trusted API gateway/WAF or shared limiter, with carefully configured proxy trust.
- Keep secrets in a managed secret manager, restrict workload identity to exact secret ARNs, rotate keys, and never commit populated environment files.

## Production blockers

Before real customer or regulated workloads, complete staging acceptance for live AWS/Azure/GCP identity and scan workflows, OIDC/MFA policy, all-route authorization, tenant isolation under concurrency, worker failure recovery, alert delivery, production TLS and managed secrets. Obtain independent security review/penetration testing and load testing. CI success is not a security certification and does not establish customer production readiness.
