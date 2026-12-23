# PostgreSQL schema baseline

`database/migrations/001_initial_postgresql.sql` defines tenants, users, memberships, provider connections, scans, assets, dependencies, findings and audit events. Tenant-owned tables have PostgreSQL row-level security policies. The application must set transaction-local tenant context and use a non-owner runtime database role. Missing tenant context denies access through the policy expression.

`database/migrations/002_cloud_authorization_grants.sql` adds a durable customer authorization registry. Grants are tenant-scoped by PostgreSQL row-level security, have explicit expiry and revocation, and store only opaque credential references. Cloud secrets, access keys and SDK objects must remain in a managed secret/identity provider and must never be written to this table.

The repository in `database/postgres_authorization.py` sets transaction-local tenant context on every read/write and supports save, lookup and revoke. It is a persistence component, not a public HTTP endpoint. The application must obtain the tenant from authenticated server-side identity and load the grant from this repository before calling the cloud discovery service.

Before production, apply migrations with a controlled migration process, use a non-owner least-privilege runtime DB role, verify cross-tenant reads/writes against a real PostgreSQL instance, and configure encrypted backups, restore drills and database monitoring. OIDC/MFA integration, managed secret resolution and production deployment are separate required controls.

## Backup and restore

See [POSTGRESQL_BACKUP_RESTORE.md](POSTGRESQL_BACKUP_RESTORE.md) for guarded custom-format backup and isolated restore utilities. The CI PostgreSQL job exercises a real PostgreSQL 16 dump/restore round trip and verifies restored tenant data, forced RLS flags, and the append-only audit trigger. The logical archive does not include cluster roles or grants, and the script does not encrypt the archive; recreate least-privilege roles and grants and use approved encrypted, off-host storage before production use.


## ZX-ASI incident cases

\`database/migrations/015_asi_security_telemetry.sql\` adds tenant-scoped append-only normalized security telemetry. \`database/migrations/016_asi_incident_cases.sql\` adds durable incident-correlation cases with forced row-level security, a stable per-tenant fingerprint, lifecycle status, severity, first/last-seen timestamps and the evidence-backed correlation report.

The API correlation flow reads only the authenticated tenant's persisted telemetry, verifies each stored payload digest before analysis, creates correlation hypotheses, upserts cases by tenant plus fingerprint, and appends each correlation event to the existing hash-chained audit ledger. Repeated processing of the same signal set resolves to the same case rather than creating duplicate cases.

Apply migration 016 through the same controlled database migration process after migrations 001–015. Do not assume a code deployment automatically applies SQL migrations. Verify the migration on a disposable PostgreSQL instance, confirm ENABLE ROW LEVEL SECURITY and FORCE ROW LEVEL SECURITY, and test cross-tenant denial using the non-owner zentrax_app role before staging acceptance.


## ZX-ASI response approvals

\`database/migrations/017_asi_response_approvals.sql\` adds tenant-isolated, expiring approval records bound to the exact response-preview digest. Approval requests require at least one bounded evidence reference. Decisions require an authenticated user UUID, reject self-approval, enforce expiry using the database clock, and append request/decision events to the hash-chained audit ledger. The approval record is governance evidence only: it is not an execution token and does not enable production mutations.

The approval API requires an OIDC-authenticated user identity; tenant API keys alone cannot request or decide approvals. A separate sandbox-tested action executor, fresh authorization checks, exact-target validation, idempotency, rollback, and post-action verification remain mandatory before any state-changing action can be enabled.
