# Cloud discovery integration boundary

AWS, Azure and GCP have independent read-only collectors and a shared dispatch adapter
at `backend.app.cloud_scan_service.run_authorized_cloud_discovery`.

The adapter accepts only one provider's explicit scope at a time:
- AWS: 12-digit account ID plus explicitly authorized region names.
- Azure: subscription UUIDs.
- GCP: project IDs.

The caller—not this adapter—must verify written authorization and resolve credentials
from server-side workload identity or a managed secret/credential provider. Never send
cloud credentials in an API request, commit them, or store them in scan results.

The adapter is not yet exposed as a public API route. That integration remains blocked
until tenant-bound authorization records, server-side credential references, provider
identity validation and audit persistence are implemented. This prevents an authenticated
tenant from selecting another tenant's cloud credentials or expanding scope.
