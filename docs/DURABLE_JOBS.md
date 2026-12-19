# Durable jobs and scan scheduling

This increment adds a tenant-tagged persistent queue and recurring schedule materializer:
- Explicit queued/running/succeeded/failed/cancelled transitions.
- Atomic worker claims, expiring leases and lease reclamation.
- Bounded attempts and capped retry delay.
- Tenant/worker checks on heartbeat and completion.
- Schedule occurrences materialized as jobs; at most one missed occurrence per schedule per invocation.
- Payloads are JSON data and are never evaluated as code.

## Worker security contract

A trusted worker must authenticate its service identity, dispatch only an allow-list of job types, validate tenant ownership, re-check the active authorization registry and exact customer-approved scope immediately before every scan, obtain credentials only from server-side provider credential chains, and persist evidence/results/audit events transactionally. A queued job is not proof of customer authorization. Never place credentials or tokens in job payloads.

## PostgreSQL production adapter foundation

`backend.app.jobs.postgres_queue` and migration `005_distributed_jobs.sql` add a PostgreSQL-backed queue table with forced tenant RLS, transaction-scoped tenant context, `FOR UPDATE SKIP LOCKED` claims, worker leases, bounded attempts, retry delay, heartbeat, finish and cancellation. Workers claim jobs for an explicit tenant; they must authenticate their service identity and revalidate customer approval and exact scope before any provider call. The PostgreSQL RLS integration suite now exercises queue isolation and lease ownership using the restricted CI runtime role.

The SQLite adapter remains for local/demo development. The PostgreSQL adapter is a persistence/lease foundation, not a complete production worker service: API enqueue wiring, authenticated worker process, schedule persistence/materialization, dead-letter operations, metrics, operational alerts, multi-worker load/failover testing and live deployment configuration remain open. Do not connect customer accounts through the SQLite adapter or treat this increment as production-ready.

## Integration

The scan API should enqueue an authorized scan request and return a job ID. A trusted worker should call the existing read-only orchestration service, persist findings/evidence and update dashboard status. Every recurring occurrence must revalidate customer authorization and scope.
