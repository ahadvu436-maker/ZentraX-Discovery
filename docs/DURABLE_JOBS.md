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

## Deployment limitation

This SQLite adapter is for local/demo development only. It is not a production distributed queue and does not provide PostgreSQL RLS, cross-host coordination, production retention or monitoring. Before production, implement the same contract on PostgreSQL with tenant RLS and transaction-safe row claiming, or use a reviewed managed queue. Run concurrency, failover, tenant-isolation and recovery tests before live use. Do not connect customer accounts through this adapter.

## Integration

The scan API should enqueue an authorized scan request and return a job ID. A trusted worker should call the existing read-only orchestration service, persist findings/evidence and update dashboard status. Every recurring occurrence must revalidate customer authorization and scope.
