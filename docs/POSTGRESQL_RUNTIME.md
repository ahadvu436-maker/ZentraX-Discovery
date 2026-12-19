# PostgreSQL Runtime Foundation

## Current status

This change adds a PostgreSQL driver, a tenant-scoped transaction helper, and an idempotent baseline migration runner. The FastAPI demo routes still use SQLite until the repository's persistence layer is fully migrated. This commit therefore does **not** claim that PostgreSQL is the active application database or that production tenant isolation has been validated.

## Configuration

Set `ZENTRAX_DATABASE_URL` to a PostgreSQL connection URL through a secret manager in deployed environments. Never commit credentials or place them in API request bodies. The helper rejects missing values and non-PostgreSQL schemes.

## Migrations

Call `run_migrations()` from a controlled migration job after the database and a least-privilege migration role are provisioned. The migration runner records `001_initial_postgresql.sql` in `schema_migrations` and applies it transactionally.

## Tenant-scoped transactions

Use `tenant_connection(tenant_id)` for tenant-owned queries. It validates the tenant UUID and sets `app.tenant_id` using transaction-local PostgreSQL configuration. RLS policies must be tested with a non-owner, non-superuser runtime role; table owners and superusers can bypass row-level security in ways that invalidate an application-level isolation test.

## Remaining work

- Migrate FastAPI repositories/routes from SQLite to PostgreSQL.
- Provision separate migration and runtime roles; runtime must not own tenant tables or be a superuser.
- Add live PostgreSQL integration tests for cross-tenant reads/writes and missing tenant context.
- Verify pool/connection lifecycle, transaction rollback and migration concurrency.
- Add managed credentials, TLS, backups and restore tests before production use.
