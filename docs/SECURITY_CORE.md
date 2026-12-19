# Security Core — current implementation

This document describes implemented security primitives and their limits. It is not a production security certification.

## RBAC

The API resolves each tenant's role from `ZENTRAX_TENANT_ROLES`, a JSON object mapping tenant IDs to one of: `owner`, `admin`, `analyst`, or `viewer`. An unmapped tenant defaults to `viewer` (least privilege). Invalid role configuration fails closed.

| Role | Create scan | Read scans/assets/findings | Read reports | Read audit | Manage members | Security config |
|---|---:|---:|---:|---:|---:|---:|
| Owner | Yes | Yes | Yes | Yes | Yes | Yes |
| Admin | Yes | Yes | Yes | Yes | Yes | No |
| Analyst | Yes | Yes | Yes | No | No | No |
| Viewer | No | Yes | Yes | No | No | No |

Example:
```bash
export ZENTRAX_TENANT_ROLES='{"local-demo-tenant":"owner"}'
```

Role assignment is currently operator-configured. A tenant member-management API, OIDC/SSO, MFA, invitations, role-change audit and credential lifecycle are not implemented yet.

## Secrets

`EnvironmentSecretProvider` is a local-development adapter that resolves named environment variables and rejects invalid names. It does not persist or print secret values. Production must use a managed secret manager and workload identity; do not put production credentials in `.env`, API bodies, source code or GitHub.

## Field encryption

Sensitive text can be encrypted with Fernet using `ZENTRAX_FIELD_ENCRYPTION_KEY`. Generate a key with:

```bash
python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
```

Keep the key in a secret manager and back it up securely. Losing the key makes encrypted values unrecoverable. Key rotation and database-wide encryption-at-rest are not implemented by this helper.

## Audit integrity

`backend.app.security.audit_integrity` provides deterministic HMAC-SHA256 event hashing and chain verification. The helper detects event alteration or broken links when the HMAC key is kept secret. The current SQLite audit table is not yet append-only and does not persist this hash chain; production requires a database migration plus external immutable/WORM retention.

## Rate limiting

The API middleware now selects a shared Redis-backed fixed-window limiter when `ZENTRAX_REDIS_URL` is configured. Redis keys contain a SHA-256 digest of the client identity; raw API keys are not used as Redis keys. Redis failures return HTTP 503 (fail closed), and production startup refuses to run without Redis. Local development may use the in-process limiter when Redis is not configured. Configure `ZENTRAX_RATE_LIMIT`, `ZENTRAX_RATE_LIMIT_WINDOW_SECONDS`, and `ZENTRAX_REDIS_URL`. Live Redis connectivity, multi-worker behavior and production proxy/IP identity policy still require deployment validation.

## Production blockers

Before handling real customer infrastructure or regulated data, complete and independently test: managed secrets and key rotation; TLS and database encryption; persistent tamper-evident audit storage; distributed rate limiting; OIDC/SSO and MFA; tenant isolation on production PostgreSQL; backup/restore; security review and penetration testing.
