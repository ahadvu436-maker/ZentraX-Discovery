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

The SQLite adapter remains for local/demo development. The PostgreSQL adapter now has an asynchronous cloud-scan API and a separate allow-listed worker process. Recurring schedule persistence/materialization on PostgreSQL, dead-letter operations, metrics, operational alerts, multi-worker load/failover testing and live deployment configuration remain open. The worker's service identity is currently established by its restricted database role and explicit tenant allow-list; a separate workload-identity integration remains to be completed. Do not connect customer accounts through the SQLite adapter or treat this increment as production-ready.

## Integration

The asynchronous cloud-scan API enqueues requests and returns a job ID. The worker calls the existing read-only orchestration service, persists findings/evidence and exposes status through the tenant-scoped job endpoint. Every execution revalidates customer authorization and scope.


## Asynchronous cloud scan execution

- `POST /api/v1/cloud-scan-jobs` accepts an exact provider scope and queues a tenant-scoped `cloud_scan` job. It requires PostgreSQL mode and the normal tenant API key + scan-create permission.
- `GET /api/v1/cloud-scan-jobs/{job_id}` returns tenant-scoped job status without exposing the stored payload.
- Run a separate worker process with `python -m backend.app.jobs.worker`. Configure `ZENTRAX_WORKER_ID` and a comma-separated, explicitly assigned `ZENTRAX_WORKER_TENANT_IDS`. Use a restricted PostgreSQL runtime role; do not run the worker as a database superuser or table owner.
- The worker accepts only the allow-listed `cloud_scan` job type, validates provider and exact scope, and calls the unified orchestrator. The orchestrator rechecks the tenant's active authorization record and cloud identity before contacting a provider. Provider credentials are resolved server-side and are never accepted in the job payload.
- Worker leases are renewed while a scan runs. Successful scan persistence uses the job UUID as the scan UUID, so a worker crash after persistence but before queue acknowledgement can be recovered idempotently. Authorization/scope errors are terminal; transient failures use bounded retries.
- This is a first operational worker implementation, not a proof of production reliability. Live AWS/Azure/GCP credentials, real customer approvals, worker crash/restart tests, multi-worker contention/load, long-running provider timeouts, alerting, dead-letter administration and deployment supervision remain NOT TESTED.
