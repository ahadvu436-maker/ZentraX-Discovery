# Runtime Operations (Phase 20)

## PostgreSQL connection pool

The API and PostgreSQL-backed repositories use a process-local bounded
`psycopg_pool.ConnectionPool`. Every API or worker process owns its own pool;
size the database's connection limit for the sum of all process pools.

Environment variables:

- `ZENTRAX_POSTGRES_DSN`: restricted application-role DSN (never commit it).
- `ZENTRAX_DB_POOL_MIN`: minimum pool size (default 1).
- `ZENTRAX_DB_POOL_MAX`: maximum pool size per process (default 10).
- `ZENTRAX_DB_POOL_TIMEOUT`: connection acquisition timeout seconds (default 10).

Tenant repositories must set `app.tenant_id` transaction-locally on every
transaction. Do not use a superuser or a table-owner DSN for application traffic.

## Migrations

Apply migrations in numeric order, including
`database/migrations/008_runtime_operations.sql`. Migration 008 creates the
shared fixed-window rate-limit table and adds the `cancelled` state to durable
cloud jobs. Run migrations using a separate deployment/admin role, not the
restricted runtime role.

## API rate limiting

When PostgreSQL is configured, API request counters are stored in
`api_rate_limit_windows` using an atomic UPSERT, shared by API replicas.
The key is a SHA-256 digest of the client IP; raw client IPs are not persisted.
`ZENTRAX_RATE_LIMIT` defaults to 120 and
`ZENTRAX_RATE_WINDOW_SECONDS` defaults to 60. SQLite development mode retains
the in-process limiter and is not a multi-instance deployment option.

## Durable worker

Run a tenant-scoped worker process with:

```sh
ZENTRAX_POSTGRES_DSN='...' \
ZENTRAX_WORKER_TENANT_ID='00000000-0000-4000-8000-000000000000' \
python -m backend.app.cloud_discovery_worker
```

Use a separate process/container per tenant until a reviewed cross-tenant
scheduler is implemented. Jobs use `FOR UPDATE SKIP LOCKED`, bounded attempts,
lease recovery, exponential retry backoff (capped at 15 minutes), audit events,
and cooperative cancellation. A cancellation request prevents a worker from
persisting results if it observes the cancellation before its completion
phase; cloud SDK calls already in progress may run until that call returns.

Cancel endpoint:
`POST /api/v1/cloud-discovery/jobs/{job_id}/cancel`
Requires the tenant API key and `SECURITY_CONFIGURE` permission.

## Readiness and operations

- `GET /health`: liveness only.
- `GET /health/ready`: checks PostgreSQL connectivity and reports pool
  utilization without returning connection strings or database error details.

Configure the platform's external monitor to poll `/health/ready` and alert
on HTTP 503, sustained pool waiters, elevated 429 rates, and worker queue age.
This repository does not yet include a vendor-specific paging/alert delivery
integration; configure that in the deployment monitoring system.

## Secret rotation

The AWS cloud credential resolver fetches the current
`AWSCURRENT` version of the external-ID secret from AWS Secrets Manager for
each discovery job; it does not cache secret values. Rotate the secret and
update the corresponding customer-side trust configuration as one coordinated
operation. Database DSN and other process environment secrets require a
controlled process restart/rollout after rotation so new pool connections use
the new DSN. Never put secret values in repository files, logs, issue reports,
or API responses.

## Validation boundaries

The PostgreSQL pool, shared API rate limiter, cancellation state and readiness
endpoint require CI/live database validation. Real AWS/Azure/GCP credentials,
managed secret permissions, alert routing credentials and a production
monitoring backend are external prerequisites. This document does not assert
production readiness.
