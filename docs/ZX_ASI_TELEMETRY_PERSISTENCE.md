# ZX-ASI Telemetry Persistence

This increment adds tenant-isolated, append-only PostgreSQL persistence for normalized security events.

- Ingestion requires an active, tenant-owned cloud authorization grant that explicitly includes telemetry.ingest.
- The grant must be unexpired and not revoked; event scope must match its approved account, region, subscription or project.
- Client-supplied authorized_scope and authorization_reference values are overwritten after server-side grant validation.
- The existing deterministic detection engine validates event schema, source/type pairing, timezone-aware timestamps and evidence references.
- Events are idempotent by tenant, source and source event ID. SHA-256 is a payload digest, not a source signature.
- Forced tenant RLS protects rows. The application role receives SELECT/INSERT only.
- The current grant-creation workflow issues inventory-only grants. A trusted approval workflow must be extended to issue telemetry.ingest; do not add it to default grants.
- A live collector/adapter and cryptographic source-signature verification remain separate work. This store does not claim to collect or cryptographically authenticate provider telemetry.
- Apply migration 015 through the repository migration runner; do not apply ad hoc in production.
