# Dependency Mapping — Data Contracts

**Status:** Proposed contract; implementation pending.

## 1. Canonical node

| Field | Type | Required | Notes |
|---|---|---:|---|
| `tenant_id` | UUID/string | Yes | Derived from trusted platform context, never from untrusted payload alone |
| `node_id` | UUID/string | Yes | Stable platform identifier |
| `provider` | enum/string | Yes | AWS, Azure, GCP, on-prem or other approved source |
| `provider_resource_id` | string | No | Provider-native identifier; protect as customer metadata |
| `asset_id` | UUID/string | Yes | Reference to shared canonical asset inventory |
| `node_type` | enum/string | Yes | Versioned node type |
| `display_name` | string | No | Sanitized customer-facing label |
| `region` | string | No | Provider/location scope |
| `attributes_ref` | string | No | Reference to minimized evidence, not an unrestricted raw payload |
| `first_seen_at` | timestamp | Yes | First observation |
| `last_seen_at` | timestamp | Yes | Most recent observation |
| `schema_version` | integer | Yes | Contract version |

## 2. Canonical edge

| Field | Type | Required | Notes |
|---|---|---:|---|
| `tenant_id` | UUID/string | Yes | Same tenant as both endpoints |
| `edge_id` | UUID/string | Yes | Stable relationship identifier |
| `source_node_id` | UUID/string | Yes | Must exist in same tenant |
| `target_node_id` | UUID/string | Yes | Must exist in same tenant |
| `relationship_type` | enum/string | Yes | Versioned edge type |
| `classification` | enum | Yes | `observed` or `inferred` |
| `confidence` | decimal 0..1 | Yes | Rule-defined; not a guarantee |
| `evidence_id` | UUID/string | Yes | Links to evidence/provenance |
| `source_system` | string | Yes | Connector or approved source |
| `observed_at` | timestamp | Yes | Time of observation |
| `valid_from` | timestamp | Yes | Relationship validity start |
| `valid_until` | timestamp/null | No | Null while considered current |
| `rule_id` | string/null | No | Required for inferred edges |
| `schema_version` | integer | Yes | Contract version |

## 3. Evidence record

Evidence is stored using the platform's approved evidence storage and metadata repository. The graph module stores references, not secrets.

Required metadata:
- tenant and job identifiers;
- connector/source identifier and source API or inventory category;
- collection timestamp and source timestamp, when available;
- normalized evidence summary;
- content hash for integrity checking;
- sensitivity classification and retention metadata;
- parser/normalizer version.

Do not store access tokens, secret values, passwords, private keys or raw connection strings.

## 4. Relationship rules

- An observed relationship must cite a concrete source observation.
- An inferred relationship must cite its rule ID and all contributing evidence references.
- A relationship must not be inferred solely from matching display names.
- A network path does not by itself prove application dependency.
- A dependency direction must be defined per edge type; the UI must explain whether an arrow means “depends on” or “connects to”.
- Cross-tenant endpoints are invalid.
- Duplicate observations update freshness and provenance without creating duplicate logical edges.
- Contradictory observations create a conflict state or history entry; do not silently discard either observation.

## 5. API shape (proposed)

### Request

```json
{
  "scope": {
    "asset_ids": ["asset-id-1"],
    "regions": ["region-a"]
  },
  "options": {
    "include_inferred": true,
    "max_depth": 4
  }
}
```

Tenant identity and authorization are injected by the platform. A client-supplied `tenant_id` must not override trusted context.

### Response

```json
{
  "job_id": "job-id",
  "status": "accepted",
  "graph_version": null,
  "links": {
    "status": "/api/v1/dependency-mapping/jobs/job-id"
  }
}
```

### Graph query response (proposed)

```json
{
  "graph_version": "version-id",
  "nodes": [],
  "edges": [],
  "coverage": {
    "observed_sources": [],
    "unavailable_sources": [],
    "unknown_relationships": true
  }
}
```

These examples are design contracts, not existing endpoints.

## 6. Error semantics

- `401`: missing or invalid authentication.
- `403`: authenticated user lacks permission or requested scope is not authorized.
- `404`: resource is not visible within the caller's tenant boundary.
- `409`: incompatible graph version or conflicting update requiring reconciliation.
- `422`: invalid scope, depth or relationship query.
- `429`: tenant/provider rate or concurrency limit reached.
- `503`: required shared dependency unavailable.

Errors must not reveal whether another tenant owns a resource.
