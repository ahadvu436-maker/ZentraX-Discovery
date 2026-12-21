# Enterprise runtime deployment

## Prerequisites

- PostgreSQL 16+ with TLS, backups/PITR, monitoring and a dedicated restricted application role.
- A separate migration/admin role.
- Customer-approved cloud roles/service principals for each provider.
- Secret Manager access for server-side cloud credentials.
- Prometheus and Alertmanager for metrics scraping and alert delivery.

## Configure

Copy `.env.enterprise.example` to an untracked `.env` and populate values
through your deployment secret manager. Do not commit the populated file.
The API and worker must use a restricted runtime DSN, not a database owner or
superuser. The worker is tenant-scoped; deploy one worker service per tenant
until a reviewed multi-tenant scheduler is implemented.

Apply all migrations in order using the migration role, including
`database/migrations/008_runtime_operations.sql`.

## Run API and worker

```sh
docker compose -f docker-compose.enterprise.yml build
docker compose -f docker-compose.enterprise.yml up -d
```

The API is bound to loopback by default; place it behind a TLS-terminating
reverse proxy or private load balancer. Do not expose `/metrics` publicly.
The worker uses the same image with a separate process command. Configure
multiple worker replicas only after sizing PostgreSQL connection limits and
validating tenant-specific scheduling.

## Monitoring and alerts

Prometheus configuration is in `monitoring/prometheus.yml`; alert rules are
in `monitoring/alerts.yml`. Configure Alertmanager receiver endpoints,
credentials, routing and escalation in the deployment environment. See
`docs/MONITORING_ALERTING.md`.

## Secret rotation

AWS customer credential secrets are fetched at the `AWSCURRENT` stage for
each job. Rotate both the secret and corresponding customer trust policy.
Rotate the PostgreSQL DSN in the secret manager and roll API/worker processes
so new pool connections use the rotated credential. Never bake secrets into
the image.

## Important readiness boundary

This deployment configuration is production-oriented scaffolding, not proof
that every product feature is enterprise-ready. Before onboarding customers,
validate actual customer-cloud discovery, five-service persistence and report
retrieval, tenant isolation under concurrency, OIDC/SSO and RBAC end-to-end,
worker retry/cancellation/recovery under process termination, alert delivery,
backup restore, security testing and load testing in a controlled staging
environment. The demo scan API still uses synthetic inventory and must not be
represented as live cloud discovery.
