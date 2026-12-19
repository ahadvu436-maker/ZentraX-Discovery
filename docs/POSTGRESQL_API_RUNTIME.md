# PostgreSQL API Runtime

## What this change enables

When `ZENTRAX_DATABASE_URL` is configured, the FastAPI scan, asset, dependency,
finding, report, and audit endpoints use the PostgreSQL repository. When it is
not configured, the existing SQLite demo backend remains available for local
development and existing tests.

The PostgreSQL path uses a transaction-local `app.tenant_id` for every
repository operation. The database RLS policy, not a client-supplied tenant
filter alone, enforces tenant row visibility.

## Important provisioning requirements

- Run schema migrations using a dedicated migration/admin identity, not the
  application runtime role.
- Provision the tenant row in `tenants` through a trusted onboarding process
  before issuing that tenant an API key.
- Configure API-key hashes to map to canonical tenant UUIDs.
- Grant the runtime role only the required table privileges. It must not be a
  superuser, must not have `BYPASSRLS`, and must not own protected tables.
- Do not use the migration/admin DSN as the API's `ZENTRAX_DATABASE_URL`.
- Keep database credentials in the deployment platform's secret manager. Do
  not commit them or paste them into source control.

## Runtime configuration

Required environment values:

- `ZENTRAX_DATABASE_URL`: PostgreSQL connection string for the restricted
  application role.
- `ZENTRAX_TENANT_API_KEY_HASHES`: JSON mapping of SHA-256 API-key hashes to
  tenant UUIDs.
- `ZENTRAX_TENANT_ROLES`: JSON mapping of tenant UUIDs to the current
  application role (owner/admin/analyst/viewer).

The API checks the database role at startup and fails closed if it is a
superuser, has `BYPASSRLS`, or owns any protected tenant table. It does not
automatically run migrations at startup.

## Current limitations

- The scan creation endpoint still generates a synthetic demo inventory. It
  does not initiate a live cloud scan.
- Tenant membership and user identity are not yet backed by OIDC/SSO or MFA;
  the current API-key and environment role mapping is a transitional MVP
  authentication mechanism.
- Audit rows receive an event digest, but a durable chained audit verifier,
  append-only permissions, and tamper-evidence verification are still future
  work.
- PostgreSQL connection pooling, managed secrets, key rotation, distributed
  rate limiting, and production operations are not included.
- This implementation requires live PostgreSQL integration tests and an
  independent security review before production use.

## Verification

GitHub Actions runs the existing SQLite/API tests and a disposable PostgreSQL
16 integration suite. The PostgreSQL suite exercises tenant A/B visibility,
cross-tenant writes, missing tenant context, transaction-local context cleanup,
and FastAPI scan/read/report/audit endpoints using a restricted database role.
