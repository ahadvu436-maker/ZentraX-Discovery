# PostgreSQL schema baseline

`database/migrations/001_initial_postgresql.sql` defines tenants, users, memberships, provider connections, scans, assets, dependencies, findings and audit events. Tenant-owned tables have PostgreSQL row-level security policies. The application must set transaction-local tenant context and use a non-owner runtime database role. Missing tenant context denies access through the policy expression.

`database/migrations/002_cloud_authorization_grants.sql` adds a durable customer authorization registry. Grants are tenant-scoped by PostgreSQL row-level security, have explicit expiry and revocation, and store only opaque credential references. Cloud secrets, access keys and SDK objects must remain in a managed secret/identity provider and must never be written to this table.

The repository in `database/postgres_authorization.py` sets transaction-local tenant context on every read/write and supports save, lookup and revoke. It is a persistence component, not a public HTTP endpoint. The application must obtain the tenant from authenticated server-side identity and load the grant from this repository before calling the cloud discovery service.

Before production, apply migrations with a controlled migration process, use a non-owner least-privilege runtime DB role, verify cross-tenant reads/writes against a real PostgreSQL instance, and configure encrypted backups, restore drills and database monitoring. OIDC/MFA integration, managed secret resolution and production deployment are separate required controls.
