# PostgreSQL schema baseline

`database/migrations/001_initial_postgresql.sql` defines tenants, users, memberships, provider connections, scans, assets, dependencies, findings and audit events. Tenant-owned tables have PostgreSQL row-level security policies. The application must set `SET LOCAL app.tenant_id` within every transaction and use a non-owner runtime database role. Missing tenant context denies access through the policy expression.

This SQL migration is a schema foundation, not proof of production tenant isolation. Before production, add a migration runner, verify transaction-scoped tenant context on every query path, test cross-tenant reads/writes using the actual runtime role, and configure encrypted backups, restore drills and database monitoring. OIDC/MFA integration and a managed secret backend are not implemented by this schema.
