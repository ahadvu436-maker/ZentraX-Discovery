# ZX-ASI normalized security telemetry contract

This contract is the input boundary for the offline asi_core.detection.DetectionEngine.

## Required event fields

| Field | Type | Requirement |
|---|---|---|
| event_id | string | Stable unique source event ID, maximum 500 characters |
| event_type | string | One of the normalized event names below |
| source | string | One of the approved source categories |
| observed_at | ISO-8601 string | Must include timezone offset |
| evidence_ref | string | Stable pointer to immutable source evidence |
| scope_id | string | Account/resource scope identifier |
| authorization_reference | string | Reference to customer-approved authorization |
| authorized_scope | boolean | Must be exactly true |

The upstream API/repository must authenticate the caller, resolve tenant membership, enforce PostgreSQL tenant RLS, verify that the authorization reference is active and that the event belongs to its exact approved scope, and retrieve evidence from a trusted tenant-scoped store. A caller-provided tenant ID or authorized_scope=true field is not proof of authorization.

The engine validates the normalized shape and explicit authorization marker but cannot independently verify the cloud provider, evidence pointer, tenant boundary, or authorization grant. It must only receive records after those checks.

## Approved source categories

- identity_provider
- cloud_control_plane
- backup_service
- endpoint_security
- platform_worker

## Initial normalized event types

| Event type | Required source | Default severity |
|---|---|---|
| privilege_grant_added | identity_provider or cloud_control_plane | high |
| suspicious_session_reuse | identity_provider | high |
| public_ingress_opened | cloud_control_plane | high |
| audit_logging_disabled | cloud_control_plane | critical |
| backup_retention_reduced | backup_service or cloud_control_plane | high |
| backup_delete_protection_disabled | backup_service or cloud_control_plane | critical |
| startup_persistence_indicator | endpoint_security | high |
| worker_lease_failure_burst | platform_worker | medium |

Unknown event types are ignored rather than guessed. Adding a rule requires source-specific evidence, documented false-positive analysis and tests.

## Output semantics

- analysis_only means no action was executed.
- Each finding references source evidence and includes deterministic severity, medium confidence and owner-verification guidance.
- A detection signal is not proof of compromise, malicious intent, attribution or successful exploitation.
- The current engine performs no telemetry collection, network access, cloud mutation, containment, credential revocation, failover or restore.

## Next integration gate

Before connecting this engine to an API or live telemetry:
1. Add tenant-scoped persistence and authorization checks for telemetry records.
2. Validate source signatures/provenance and prevent event replay.
3. Add ingestion timestamps, clock-skew handling, source health and coverage metrics.
4. Add per-tenant quotas, retention, redaction and audit events.
5. Add end-to-end cross-tenant negative tests and staging acceptance.
6. Keep all response operations read-only until a separate approval-bound action framework is implemented and independently reviewed.
