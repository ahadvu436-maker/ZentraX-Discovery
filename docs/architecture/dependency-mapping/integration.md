# Dependency Mapping — Platform Integration

**Status:** Proposed integration plan; no runtime wiring is performed by this document.

## 1. Integration boundary

Dependency Mapping is a domain module inside ZentraX Discovery. It must call shared platform capabilities through explicit interfaces and must not instantiate parallel identity, tenant, credential, job, audit or reporting systems.

## 2. Dependency direction

```mermaid
flowchart LR
    API[Platform API] --> AUTH[Identity and Authorization]
    API --> JOB[Job Orchestrator]
    JOB --> ADAPTER[Connector Adapters]
    ADAPTER --> INVENTORY[Shared Asset Inventory]
    INVENTORY --> GRAPH[Dependency Mapping]
    ADAPTER --> GRAPH
    GRAPH --> RISK[Risk Analysis]
    GRAPH --> DR[Backup and DR]
    RISK --> REPORT[Unified Reporting]
    DR --> REPORT
    GRAPH --> REPORT
```

The graph module may depend on shared platform interfaces. Shared platform modules must not import implementation internals from Dependency Mapping.

## 3. Required interfaces

### Authorization context
The platform supplies a trusted context containing tenant ID, principal ID, effective roles/permissions, authorization grant ID and approved scope. The module rejects missing or invalid context.

### Asset inventory
Use canonical asset IDs from the shared inventory. If a provider observation cannot be resolved, record it as an unresolved observation for reconciliation; do not invent a canonical identity.

### Connector observations
Accept normalized observations from approved read-only connectors. Each observation must include provider, source resource ID, scope, timestamp and provenance reference.

### Job orchestration
Use the existing shared queue/worker lifecycle for scheduling, leases, retries, heartbeat, cancellation and tenant concurrency. No module-owned queue.

### Persistence
Use tenant-scoped repositories and platform PostgreSQL/RLS conventions. All graph reads and writes require transaction-scoped tenant context. Never trust a tenant ID supplied only in request JSON.

### Audit and telemetry
Record request, authorization grant, job lifecycle, graph snapshot creation, export and administrative changes. Logs must not contain credentials or raw secrets.

## 4. Cross-module use cases

### Risk Analysis
Provide dependency path, criticality, shared component exposure, upstream/downstream impact and evidence confidence. Risk Analysis owns risk scoring; Dependency Mapping supplies graph facts and must not silently create a second risk score.

### Backup & DR Assessment
Provide asset-to-backup and asset-to-recovery-plan relationships, dependency ordering candidates and missing/unknown coverage. Recovery execution remains outside this module.

### Cloud Asset Discovery
Consume canonical asset observations and add relationship evidence. Do not run a separate inventory crawler if the existing connector already collected the needed facts.

### Identity & Access Visibility (future module)
Accept approved principal-to-resource access relationships through a versioned contract. Do not directly read identity secrets or assume that a principal's presence proves effective access.

### Network Exposure Analysis (future module)
Accept observed network paths and exposure evidence. Preserve the distinction between network reachability and application dependency.

## 5. API namespace proposal

Potential future endpoints:
- `POST /api/v1/dependency-mapping/jobs`
- `GET /api/v1/dependency-mapping/jobs/{job_id}`
- `GET /api/v1/dependency-mapping/graphs/{graph_version}`
- `GET /api/v1/dependency-mapping/paths`
- `GET /api/v1/dependency-mapping/assets/{asset_id}/impact`

These are proposals only. Before implementation, inspect current route conventions and avoid route collisions with existing APIs.

## 6. Rollout sequence

1. Review current `dependency_engine/mapper.py`, its callers and tests.
2. Map existing models and outputs to the proposed node/edge/evidence contracts.
3. Write an adapter around existing logic where safe; do not fork duplicate graph algorithms.
4. Add tenant-aware persistence and repository tests.
5. Add API routes through the main application router using shared auth dependencies.
6. Add worker registration using the shared job system.
7. Integrate graph context with Risk Analysis and Backup & DR using versioned interfaces.
8. Add dashboard/report consumers.
9. Validate with synthetic fixtures and isolated authorized cloud test accounts.
10. Submit a reviewable PR; do not merge or deploy without human approval.

## 7. Non-goals for first implementation

- Microservice deployment or a separate database.
- Autonomous infrastructure changes.
- Live production scanning.
- Unbounded graph traversal.
- Customer-facing claims of complete topology coverage.
