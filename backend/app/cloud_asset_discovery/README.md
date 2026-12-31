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
