# Cloud discovery integration

## Implemented API path

The authorized AWS, Azure and GCP discovery workflow is exposed through the tenant-scoped FastAPI routes. The API enqueues durable jobs; the worker performs provider reads using server-side identity bindings.

### Authorization and scan routes

- `POST /api/v1/cloud-discovery/grants` — create a tenant-owned, owner-authorized read-only grant with an authorization reference, approver, expiry and explicit provider scope.
- `GET /api/v1/cloud-discovery/grants` — list grants for the authenticated tenant.
- `DELETE /api/v1/cloud-discovery/grants/{grant_id}` — revoke a tenant-owned grant.
- `POST /api/v1/cloud-discovery` — enqueue a scan using an existing grant.
- `GET /api/v1/cloud-discovery/scans` and `GET /api/v1/cloud-discovery/scans/{scan_id}` — retrieve tenant-scoped scan status and persisted evidence.
- `GET /api/v1/cloud-discovery/scans/{scan_id}/analysis/{dependencies|backup|risks}` — retrieve persisted analysis.
- `GET /api/v1/cloud-discovery/scans/{scan_id}/report.{csv|pdf}` — export tenant-scoped evidence.

Routes accept a tenant API key or a valid OIDC browser session. PostgreSQL-backed cloud-discovery routes require a UUID-backed tenant context and enforce tenant-scoped authorization. User membership and role data are resolved server-side; the browser cannot select a different tenant's credentials.

## Provider scope and identity

Each request is restricted to the scope stored in the tenant-owned grant:

- AWS: a 12-digit account ID and approved AWS regions. The collector verifies the caller account identity before collection.
- Azure: approved subscription IDs; the connector verifies the subscription context returned by the provider.
- GCP: approved project IDs; the connector verifies project identity before collection.

The provider collectors use read-only control-plane operations. Their coverage is a documented vertical slice, not an exhaustive inventory of every cloud service. Partial pages, permission errors, unsupported resources and coverage limitations must remain visible. Missing inventory is not proof that an asset does not exist.

## Server-side credentials

The browser and scan request never contain cloud secrets. The worker resolves the tenant/provider binding from `ZENTRAX_CLOUD_IDENTITY_BINDINGS` and retrieves secrets through the configured secret-manager reference:

- AWS: `role_arn` plus `external_id_secret_arn`; the workload reads the external ID and assumes the customer role.
- Azure: `azure_tenant_id`, `azure_client_id` and `client_secret_arn`.
- GCP: `service_account_secret_arn` for the service-account credential.

The worker runs only for its explicit tenant UUID allowlist. PostgreSQL job claims use tenant context, leases and row locking so concurrent workers do not claim the same job. Revoke grants when access is no longer approved.

## Verification boundary

Automated tests use mocked provider clients and validate scope checks, identity handling, persistence, worker lifecycle and tenant isolation. They are not live AWS/Azure/GCP account validation. No live customer scan is claimed by this document.

Before a pilot, use dedicated test accounts/projects, written authorization, read-only identities and narrow scopes. Record the approver, provider, scope, UTC timestamp, scan/job IDs, expected and observed coverage, provider errors and report checksums. Do not put credentials in chat, source control, browser forms, logs or API request bodies.

The legacy `/api/v1/scans` demo endpoints use synthetic data and must not be described as live cloud discovery. Do not use fixed local/customer IP addresses as identity or scan targets.
