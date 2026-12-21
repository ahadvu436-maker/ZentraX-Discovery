# Security Core — implemented controls and limits

This document separates controls implemented in code from production controls that require deployment and independent validation. It is not a security certification.

## Authentication and authorization

- API-key authentication resolves a tenant from a stored SHA-256 key hash and fails closed for missing/invalid mappings.
- OIDC authorization-code login uses PKCE S256, issuer discovery, ID-token validation against trusted JWKS, one-use state, browser binding and opaque server-side PostgreSQL sessions.
- OIDC users must be pre-provisioned and linked to the configured issuer and stable subject. Login does not create users or grant roles.
- OIDC session issuance requires a signed `amr` value of `mfa` and an `auth_time` no older than 300 seconds (with 60 seconds of future clock tolerance). The IdP must enforce and truthfully attest MFA; the application cannot independently prove the user's second factor.
- Tenant membership roles are database-backed. Role changes are restricted (only an owner can assign owner; last owner cannot be demoted) and appended to the tenant audit chain.
- The current OIDC deployment supports one configured issuer and tenant per deployment. Invitation/deactivation workflows and full identity lifecycle remain deployment/product gates.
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
- Provider access is limited by customer-side IAM/RBAC and the approved account, subscription, project and region scope. Review provider permission guides before enabling a grant.
- The collectors are partial inventory adapters. Collection errors and coverage limitations must be reviewed; absence from results is not proof of absence.

## Audit, encryption and rate limits

- PostgreSQL audit events use an append-only database control and hash-chain verification; external immutable/WORM anchoring is a separate deployment control.
- AWS KMS envelope-encryption support is available as an additive primitive; existing database fields are not automatically migrated and managed key policy/rotation must be verified in deployment.
- A PostgreSQL shared rate limiter is available when PostgreSQL runtime is enabled; an ingress WAF is still required for volumetric and pre-authentication protection. The AWS WAF template is not deployed by CI.
- Keep secrets in a managed secret manager, restrict workload identity to exact secret ARNs, rotate keys, and never commit populated environment files.

## Production blockers

Before real customer or regulated workloads, complete staging acceptance for live AWS/Azure/GCP identity and scans, real IdP MFA policy and identity lifecycle, authorization of every route and provider operation, tenant isolation under concurrency, worker failure recovery, alert delivery, production TLS, managed secrets/KMS, external immutable audit anchoring, WAF deployment and tuning. Obtain independent security review/penetration testing and load testing. CI success is not a security certification and does not establish customer production readiness.
