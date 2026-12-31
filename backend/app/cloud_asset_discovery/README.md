# Cloud_asset_discovery

Multi-tenant, read-only asset discovery for AWS, Azure and GCP.

## Run
    pip install -r requirements.txt -r requirements-dev.txt
    pytest
    mypy config models schemas security core providers repositories integrations services api workers bootstrap.py main.py
    uvicorn main:app

Out of the box `main.py` rejects every request and resolves no secrets. Before use, supply:
- an `IdentityProvider` (`integrations/existing_backend.py`)
- a `SecretResolver` (`providers/common/secrets.py`)
- optionally a shared `TaskQueue` (`integrations/existing_worker.py`)

## Flow
API -> DiscoveryService -> DiscoveryEngine.submit -> queue -> DiscoveryWorker ->
DiscoveryEngine.run -> scanners -> repositories

## API (bearer token, prefix /v1)
| Method | Path | Permission |
|---|---|---|
| POST | /providers | provider:manage |
| GET | /providers, /providers/{id} | discovery:read |
| PUT, DELETE | /providers/{id}/grant | provider:manage |
| POST | /discoveries | discovery:run |
| GET | /jobs/{id}, /jobs/{id}/result | discovery:read |
| POST | /jobs/{id}/cancel | discovery:cancel |
| GET | /assets, /assets/{id}, /assets/{id}/relationships, /inventory/summary | discovery:read |

## Secrets (`scheme://<tenant_id>/path`)
- AWS: `role_arn`, `external_id` (generate it on the platform side, unique per tenant;
  tenants must not be able to write it)
- Azure: `directory_id`, `client_id`, `client_secret`
- GCP: `service_account_json`

## Configuration
`CAD_DATABASE_PATH`, plus the `CAD_*` variables in `config/settings.py`.

## Behaviour to know
- A stopped worker's job is failed after 120 s without a heartbeat and resubmitted once.
- Shutting a worker down cancels its current job; it is not resubmitted.
- Cancelling a running job takes effect at the worker's next heartbeat (about 10 s).

## Known gaps
- Deleted cloud resources and old relationships are never removed; use `last_seen_at`.
- No rate limit on the API or per-second limit on cloud calls.
- 120 s timeout per resource type and region.
- Each worker loop runs one job at a time.
- Account update/delete endpoints are not implemented.
- No live cloud testing has been done.


## Application service layer

The package composition root wires these application services:
- `ProviderService`: tenant-scoped provider account registration and time-bounded, revocable grants.
- `DiscoveryService`: authorized job submission and tenant-scoped result retrieval.
- `ScanLifecycleService`: queue dispatch, job execution, cancellation and lifecycle reads.
- `AssetService`: tenant-scoped asset search, detail, relationship and metadata-history reads.
- `InventoryService`: inventory totals grouped by provider, resource type and region.
- `AuditService`: records account, grant and discovery lifecycle events through the configured audit sink.

All provider permissions are derived from the resource registry; callers cannot submit arbitrary cloud permission strings. Provider account creation and grant mutation require the explicit `provider:manage` permission. Asset and job filters use bound SQL parameters; query structure is fixed.

## Verification boundary

The package test suite uses mocked AWS/Azure/GCP clients and fake credentials. These tests verify application behaviour and isolation; they do not prove that a real customer cloud account can be scanned. Do not interpret mocked provider tests as live-provider certification.

The standalone `main.py` is a fail-closed development harness: it uses an empty static identity provider, an unconfigured secret resolver, SQLite persistence and an in-memory queue. It intentionally cannot authenticate real users or resolve production credentials. Do not deploy this standalone harness for customer workloads.

## Production integration gates (not yet complete)

Before an enterprise pilot, the host platform must supply and validate:
1. A verified adapter to the platform's OIDC/API-key identity and RBAC, including revocation-aware worker authorization.
2. A tenant-scoped production secret manager adapter; secrets must remain server-side and never be returned by provider APIs or logs.
3. A shared durable database adapter with tenant isolation/RLS and migrations for provider accounts, grants, assets, relationships, job state, metadata history, results and audit events. The current package database adapter is SQLite-only.
4. A durable, multi-worker queue/claim strategy with atomic job leasing, heartbeat, cancellation and bounded retry semantics. The current in-memory queue is development-only.
5. A root-application API integration and end-to-end tenant/role tests. This package is not yet mounted in the root FastAPI application.
6. Live, customer-authorized read-only smoke tests for each supported provider/resource type, with no modify/remediate/delete operations.
7. Operational validation for rate limits, timeouts, partial failures, telemetry, alerting, backup/restore and key rotation.

No live cloud account has been scanned. The above gates must be closed and evidenced before calling this production-ready or enterprise-pilot-ready.
