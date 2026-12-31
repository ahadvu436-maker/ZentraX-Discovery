# Dependency Mapping — Threat Model

**Status:** Initial design threat model; security review required before implementation or pilot.

## Assets to protect

- Customer topology, asset identifiers and relationship metadata.
- Tenant graph snapshots, evidence and exported reports.
- Cloud authorization grants and connector credentials managed by shared platform services.
- User identity, roles, tenant membership and audit history.
- Integrity and provenance of dependency relationships.

## Trust boundaries

1. Customer browser to platform API.
2. Platform API to job queue and workers.
3. Workers to cloud/provider APIs and customer-approved inventory sources.
4. Workers to shared repositories and evidence storage.
5. Dependency Mapping to Risk, Backup & DR and Reporting modules.
6. Tenant-to-tenant boundaries in shared infrastructure.

## Threats and controls

| Threat | Required controls |
|---|---|
| Cross-tenant graph disclosure | Trusted tenant context, PostgreSQL RLS, tenant-aware cache keys, negative isolation tests |
| Unauthorized collection | RBAC, explicit grant, scope validation before connector calls |
| Credential exposure | Shared server-side secret manager, redaction, no browser/source-control secrets |
| Forged or poisoned asset metadata | Treat provider tags and names as untrusted; validate and encode output |
| False dependency inference | Evidence references, rule IDs, confidence, observed/inferred labels and reviewable provenance |
| Stale or contradictory topology | Freshness timestamps, graph versions, history and conflict state |
| Graph traversal denial of service | Maximum depth, bounded result size, query timeout, rate and concurrency limits |
| SQL injection | Parameterized queries and fixed allow-lists for dynamic identifiers |
| Malicious export or stored XSS | Context-aware output encoding, safe CSV/PDF handling and export authorization |
| Worker replay or duplicate edges | Idempotency keys, uniqueness constraints and shared lease/fencing controls |
| Sensitive topology in logs | Structured redacted logs and restricted access |
| Accidental infrastructure mutation | Read-only provider permissions and tests asserting no mutating API calls |

## Abuse cases

- A user changes an asset ID in a request to access another tenant's graph.
- A customer tag contains HTML/script-like content rendered in the dashboard.
- A malicious or compromised connector returns false edges to hide a critical dependency.
- A user requests an extremely deep traversal across a very large graph.
- A retry replays an old job and overwrites newer relationship evidence.
- An export URL or cache entry is reused across tenant contexts.

## Security acceptance checks

- Missing tenant context fails closed.
- Cross-tenant node and edge references are rejected at repository and database layers.
- Out-of-scope resource IDs are rejected before provider API access.
- All dynamic SQL identifiers are selected from fixed allow-lists; values are parameterized.
- Graph query depth, node count, execution time and export size are bounded.
- Evidence integrity and provenance can be verified.
- Observed and inferred edges remain distinguishable in every consumer.
- Secrets and sensitive payloads are absent from logs, traces and error messages.
- Connector permissions and tests demonstrate read-only behavior.
- Access to graph snapshots and exports is audited.
- Security tests, dependency checks and independent review pass before pilot approval.

## Operational incident response

If graph data is suspected to be exposed or corrupted:
1. Stop affected graph queries/exports and revoke affected access through platform controls.
2. Preserve relevant audit records and graph versions.
3. Identify affected tenants and evidence scope without exposing other tenant data.
4. Rotate potentially exposed credentials through the shared secret-management process.
5. Rebuild graph snapshots from verified evidence where integrity is uncertain.
6. Notify stakeholders under the platform incident process and applicable contractual/legal requirements.

This threat model is a starting point, not proof of security or a substitute for formal threat modelling and independent review.
