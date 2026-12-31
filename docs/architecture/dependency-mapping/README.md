# Dependency Mapping — Architecture

**Status:** Architecture proposal; documentation only.  
**Product:** ZentraX Discovery  
**Module ID:** `dependency-mapping`

## 1. Purpose

Dependency Mapping builds an evidence-backed view of how discovered infrastructure assets and services depend on one another. It helps an operator understand service topology, critical paths, shared dependencies and potential blast radius when a component becomes unavailable or misconfigured.

This module is part of the unified ZentraX Discovery platform. It is not a separate product, identity system, tenant boundary or independent source of truth.

## 2. Design principles

1. **Evidence first:** every relationship records its source, observation time, collection method and confidence.
2. **Tenant isolation:** every query, graph node, edge, job and evidence record is scoped to the authenticated tenant.
3. **Read-only by default:** discovery and mapping never change customer infrastructure.
4. **Explicit uncertainty:** inferred relationships are labelled as inferred; missing observations are not proof that a dependency does not exist.
5. **Provider-neutral model:** AWS, Azure, GCP and future on-prem connectors map into a common graph schema.
6. **Shared platform services:** use the platform's identity, authorization, job orchestration, asset inventory, audit, storage and reporting capabilities.
7. **Incremental and explainable:** graph updates preserve provenance and allow operators to understand why a relationship exists.
8. **Resilient modularity:** module failures must not take down unrelated Discovery capabilities.

## 3. High-level architecture

```mermaid
flowchart TD
    UI[Unified Discovery Dashboard]
    API[Platform API and Tenant Context]
    AUTH[Shared Identity, RBAC and Scan Authorization]
    JOB[Shared Job Orchestrator and Worker Queue]
    ASSET[Shared Asset Inventory]
    CONN[Authorized Read-only Connectors]
    NORM[Normalization and Identity Resolution]
    OBS[Dependency Evidence Collector]
    GRAPH[Dependency Graph Builder]
    STORE[(Shared Tenant-scoped PostgreSQL)]
    EVID[(Evidence and Object Storage)]
    RISK[Shared Risk Analysis]
    DR[Backup and DR Assessment]
    REPORT[Unified Reporting]

    UI --> API
    API --> AUTH
    API --> JOB
    JOB --> CONN
    CONN --> NORM
    ASSET --> NORM
    NORM --> OBS
    OBS --> GRAPH
    GRAPH --> STORE
    OBS --> EVID
    STORE --> RISK
    STORE --> DR
    RISK --> REPORT
    DR --> REPORT
    GRAPH --> API
    REPORT --> UI
```

## 4. Responsibilities

### In scope
- Build and query asset-to-asset and service-to-service dependency relationships.
- Represent network reachability observations, application/service links, data-store dependencies, identity/access relationships when supplied by authorized modules, and backup/recovery dependencies.
- Track direct, indirect and inferred relationships.
- Calculate graph traversal, upstream/downstream impact and dependency criticality.
- Provide graph snapshots and change history for the unified dashboard.
- Supply evidence-linked dependency context to Risk Analysis and Backup & DR Assessment.

### Out of scope
- Active exploitation, port scanning beyond separately authorized connector capabilities, credential harvesting or password testing.
- Automatic remediation, configuration changes, restart, failover or restore.
- Treating a network connection as proof of application-level dependency.
- Replacing cloud-provider inventories, CMDBs or customer-owned source-of-truth systems.
- Creating a second tenant, identity, authorization or billing system.

## 5. Graph model

The graph is a directed, typed, tenant-scoped graph.

**Node types**
- `cloud_account`, `subscription`, `project`, `region`
- `compute_instance`, `container_workload`, `kubernetes_service`
- `network`, `subnet`, `load_balancer`, `endpoint`
- `database`, `storage_resource`, `queue`, `cache`
- `application_service`, `backup_resource`, `recovery_plan`
- `identity_principal` (only when supplied by an authorized identity source)

**Edge types**
- `runs_on`, `connects_to`, `routes_to`, `reads_from`, `writes_to`
- `depends_on`, `hosted_in`, `attached_to`, `protected_by_backup`
- `recovers_from`, `accessed_by`, `fronted_by`

Each edge includes: `tenant_id`, `source_node_id`, `target_node_id`, `relationship_type`, `evidence_id`, `source_system`, `observed_at`, `valid_from`, optional `valid_until`, `confidence`, `classification` (`observed` or `inferred`), and schema version.

## 6. Processing lifecycle

1. The user requests a dependency analysis through the unified platform.
2. The platform verifies tenant membership, role, explicit authorization and scan scope.
3. The shared orchestrator creates a tenant-bound job and schedules authorized read-only collection.
4. Connectors return normalized asset observations with source provenance.
5. Identity resolution links observations to canonical asset IDs without merging across tenants.
6. Relationship extractors create candidate edges and attach evidence.
7. Validation applies relationship-specific rules, confidence thresholds and deduplication.
8. The graph builder writes a versioned graph snapshot and relationship history.
9. Risk and Backup & DR modules consume graph facts through stable internal contracts.
10. The dashboard and reports show relationships, evidence, confidence and collection coverage.

## 7. Confidence and evidence

- **Observed:** directly returned by a trusted authorized API or customer-approved inventory source.
- **Inferred:** derived from multiple observations or deterministic rules.
- Confidence is a documented score from 0 to 1, not a security guarantee.
- The UI must show evidence source, observation timestamp and confidence for each relationship.
- Stale evidence is marked stale according to source-specific freshness policy.
- Unknown or unobserved relationships must remain unknown, not silently become absent.
- Conflicting evidence is retained and surfaced for review rather than overwritten without trace.

## 8. Shared platform integration

| Platform capability | Dependency Mapping usage |
|---|---|
| Identity / OIDC / MFA / RBAC | Authenticate users and authorize graph access |
| Tenant context and PostgreSQL RLS | Enforce tenant boundary for every graph operation |
| Cloud authorization grants | Enforce customer-approved account, subscription, project and region scope |
| Asset inventory | Reuse canonical asset identities; avoid duplicate inventory |
| Job orchestration | Schedule, retry, cancel and observe mapping jobs |
| Secrets management | Resolve connector credentials server-side only |
| Audit chain | Record requests, scope, job transitions and graph exports |
| Risk Analysis | Consume dependency paths and blast-radius context |
| Backup & DR Assessment | Relate assets to backup resources and recovery plans |
| Reporting | Render evidence-linked graph summaries in unified reports |
| Observability | Emit structured logs, metrics and traces with tenant-safe identifiers |

## 9. Security and privacy

- Never accept provider credentials in browser requests or source control.
- Enforce authorization and scope validation before connector execution.
- Apply tenant context at API, worker, repository and evidence boundaries.
- Do not log secrets, tokens, raw connection strings or sensitive payloads.
- Minimize stored topology details; apply retention and deletion policy approved by the platform.
- Protect graph exports with the same authorization as source records.
- Treat customer-provided names, tags and metadata as untrusted data.
- No cross-tenant graph joins, search, cache keys or export paths.

## 10. Operational requirements

- Idempotent job and edge upserts.
- Bounded retries, leases, heartbeat and cancellation through shared orchestration.
- Pagination, provider throttling and per-tenant concurrency limits.
- Versioned graph schema and deterministic normalization.
- Structured telemetry without secrets or unnecessary sensitive topology.
- Graph queries must have bounded depth, time and result size.
- Large graph traversal should run asynchronously and return a job/result reference.

## 11. Delivery phases

1. **Contract and baseline:** document canonical asset IDs, edge schema, provenance and tenant requirements.
2. **Existing engine assessment:** review `dependency_engine/mapper.py` and current tests; reuse compatible logic rather than create a parallel engine.
3. **Core graph:** persist nodes, edges, evidence and graph versions using shared repositories and RLS.
4. **MVP relationships:** map provider-observed attachment, routing, compute, storage and database relationships.
5. **Cross-module integration:** expose graph context to Risk Analysis and Backup & DR.
6. **Dashboard and reporting:** add graph exploration, impact paths and evidence views.
7. **Validation:** prove tenant isolation, authorization, correctness, performance and read-only behavior in isolated test accounts.

## 12. Acceptance gates

- Every graph record is tenant-scoped and RLS-tested.
- Unauthorized or out-of-scope collection is rejected before connector access.
- Every edge has provenance, timestamp and relationship classification.
- Direct and inferred relationships are distinguishable in API and UI.
- Duplicate observations are idempotent and conflicting evidence is retained.
- Graph traversal is bounded and cannot expose another tenant's data.
- Risk and DR consumers use versioned contracts.
- Mutation-safety tests prove the module performs no customer-resource writes.
- Unit, integration, security and performance tests pass before pilot use.

## 13. Current implementation boundary

This folder defines the intended architecture only. It does not claim that the described APIs, persistence schema, graph engine, dashboard or integrations are implemented. The existing `dependency_engine` must be assessed and reconciled with this design before implementation begins.
