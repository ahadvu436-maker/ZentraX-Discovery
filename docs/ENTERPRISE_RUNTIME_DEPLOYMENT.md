# Enterprise runtime deployment

## Prerequisites

- PostgreSQL 16+ with TLS, backups/PITR, monitoring and a dedicated restricted application role.
- A separate migration/admin role.
- Customer-approved cloud roles/service principals for each provider.
- Secret Manager access for server-side cloud credentials.
- Prometheus and Alertmanager for metrics scraping and alert delivery.

## Configure

Copy `.env.enterprise.example` to an untracked `.env` and populate values
through your deployment secret manager. Do not commit the populated file.
The API and worker must use a restricted runtime DSN, not a database owner or
superuser. The worker supports an explicit, bounded tenant UUID allowlist via
`ZENTRAX_WORKER_TENANT_IDS` (or the legacy single-tenant variable). Configure
only tenants approved for this worker deployment; multiple worker replicas may
share the allowlist because PostgreSQL row locks and `SKIP LOCKED` coordinate
claims. Do not use a privileged cross-tenant tenant-enumeration query.

### Tenant API-key authentication

API-key tenant mappings now require versioned, peppered HMAC-SHA256 digests.
Set `ZENTRAX_TENANT_API_KEY_PEPPER` to a cryptographically random secret of
at least 32 bytes in the deployment secret manager, and set
`ZENTRAX_TENANT_API_KEY_HASHES` to a JSON object mapping
`hmac-sha256:v1:<64-hex-digest>` keys to tenant IDs. Never put the pepper or
plaintext API keys in source control, logs, browser code or the mapping.

Generate a pepper and mapping in a trusted administrative environment. Example
Python (run locally; do not paste real keys or the pepper into chat):

```python
import hashlib
import hmac
import json
import secrets

pepper = secrets.token_hex(32)  # store this exact text as the environment secret
api_key = secrets.token_urlsafe(32)  # deliver securely to its tenant once
digest = hmac.new(pepper.encode("utf-8"), api_key.encode("utf-8"), hashlib.sha256).hexdigest()
mapping = {f"hmac-sha256:v1:{digest}": "TENANT_UUID"}
print("PEPPER=" + pepper)
print("API_KEY=" + api_key)
print("MAPPING_JSON=" + json.dumps(mapping))
```

Store the pepper and mapping as separate managed secrets and deliver the API
key to the tenant through a one-time secure channel. The application reads the
pepper as UTF-8 text, so the example deliberately uses the exact same text
value as the HMAC key input.

Legacy unkeyed SHA-256 mappings are intentionally rejected. Before deploying
this version, generate a new API key for each tenant, build a new HMAC mapping,
update both managed secrets atomically during a controlled maintenance window,
and revoke the old keys. Do not enable a legacy fallback. Verify valid-key
authentication, invalid-key rejection and tenant isolation in staging before
cutover.

Apply all migrations in order using the migration role, including
`database/migrations/008_runtime_operations.sql` and
`database/migrations/009_cloud_scan_analysis.sql`, `010_oidc_sessions.sql`,
`011_persisted_service_assessments.sql` and `012_oidc_browser_binding.sql`.

## Run API and worker

```sh
docker compose -f docker-compose.enterprise.yml build
docker compose -f docker-compose.enterprise.yml up -d
```

The API is exposed only on the private Docker Compose service network;
the compose file does not bind it to a host or local IP address. Attach a
TLS-terminating reverse proxy or private load balancer to this network and
route traffic to the `api:8000` service name. Do not publish `/metrics`
publicly. The worker metrics endpoint is exposed only to services on the
compose network and is scraped by Prometheus using the `worker:8001` service
name. The worker uses the same image with a separate process command. Configure
multiple worker replicas only after sizing PostgreSQL connection limits and
validating tenant-specific scheduling. Set `ZENTRAX_WORKER_TENANT_IDS` to an explicit comma-separated allowlist of tenant UUIDs (or the legacy single `ZENTRAX_WORKER_TENANT_ID`). The worker claims jobs one tenant at a time, sets transaction-local PostgreSQL RLS context for that tenant, and never enumerates tenants through a privileged cross-tenant query. Multiple worker replicas may share the allowlist; PostgreSQL row locks and `SKIP LOCKED` prevent duplicate claims.

Provider requests use per-request timeouts rather than a scan-wide deadline. Set `ZENTRAX_CLOUD_CONNECT_TIMEOUT_SECONDS` (default `10`) and `ZENTRAX_CLOUD_REQUEST_TIMEOUT_SECONDS` (default `60`); both must be finite values from `0.1` through `600` seconds. AWS applies these as Botocore connection/read timeouts to discovery, Secrets Manager and STS calls, with at most three total attempts; Azure applies them to each Resource Graph HTTP request; GCP applies the request timeout to each Cloud Asset RPC/page. A provider timeout is recorded as a safe partial-result error when other inventory was collected. These settings do not guarantee live provider compatibility.

## Monitoring and alerts

Prometheus configuration is in `monitoring/prometheus.yml`; alert rules are
in `monitoring/alerts.yml`. Configure Alertmanager receiver endpoints,
credentials, routing and escalation in the deployment environment. See
`docs/MONITORING_ALERTING.md`.

## Tenant-bound cloud identity bindings

Populate `ZENTRAX_CLOUD_IDENTITY_BINDINGS` through the deployment secret
manager. Each entry must uniquely bind a tenant UUID, provider and opaque
credential reference. The customer request never contains a cloud secret.

- AWS: `role_arn` and `external_id_secret_arn`; the worker reads the external
  ID from Secrets Manager and assumes the customer role with STS.
- Azure: `azure_tenant_id`, `azure_client_id` and `client_secret_arn`;
  the referenced secret contains the service-principal client secret.
- GCP: `service_account_secret_arn`; the referenced secret contains the
  service-account JSON key. The adapter requests the cloud-platform read-only
  OAuth scope.

The ZentraX workload identity needs least-privilege
`secretsmanager:GetSecretValue` access to only the configured secret ARNs.
Customer-side IAM/RBAC grants must be read-only and scoped to the approved
subscription, project or account. Do not use broad owner/editor roles.

## Secret rotation

All provider secrets are fetched at the `AWSCURRENT` stage for each job.
Rotate the secret value and the corresponding customer trust/service-principal
or service-account policy. Rotate the PostgreSQL DSN in the secret manager and
roll API/worker processes so new pool connections use the rotated credential.
Never bake secrets into the image. This is secret re-resolution on each job,
not an automated rotation orchestrator; expiry, revocation and rotation
notifications still require deployment-side controls.

## Important readiness boundary

This deployment configuration is production-oriented scaffolding, not proof
that every product feature is enterprise-ready. Before onboarding customers,
validate actual customer-cloud discovery for AWS/Azure/GCP, tenant isolation
under concurrency, OIDC authorization-code flow/SSO and database-backed user
RBAC end-to-end, worker retry/cancellation/recovery under process termination,
alert delivery, backup restore, security testing and load testing in a
controlled staging environment. The OIDC module now includes browser login,
PKCE, browser-bound state, server-side sessions and database-backed membership
roles. Real identity-provider round-trip, MFA policy and identity lifecycle
acceptance remain deployment gates. The legacy demo scan API uses synthetic
inventory and must not be represented as live cloud discovery. CI provider
tests use mocked clients; they are not live validation against customer cloud
accounts.

## Browser OIDC login and database-backed roles

Configure the OIDC values in `.env` and follow `docs/OIDC_SESSION_SETUP.md`.
The login routes are mounted at `/auth/oidc`. Pre-provision users and their
tenant membership rows; no role is assigned by an external token. The
PostgreSQL membership role is resolved for authenticated requests. The
configured issuer and tenant are deployment-wide; deploy separate instances
when separate issuer/tenant configurations are required.

## Prometheus and Alertmanager deployment

The enterprise compose file now includes Prometheus and Alertmanager. Set all
SMTP variables in the deployment secret manager before starting the stack.
Prometheus/Alertmanager ports are internal-only in this compose file. Validate
delivery in staging by triggering a controlled test alert and confirming both
receipt and resolved notification. CI config validation does not prove SMTP
delivery.

## Live cloud validation and secret rotation acceptance

Do not run these drills against a production customer without written scope
approval. Use dedicated AWS, Azure and GCP test tenants/projects with read-only
permissions, a narrow allow-listed resource scope and a designated operator.

For each provider: create a tenant-bound credential binding in the deployment
secret manager; run a discovery job; verify provider identity/account metadata,
inventory completeness and partial-error reporting; verify the scan report is
persisted and retrievable; confirm a second tenant cannot read the job or report;
then revoke the grant and confirm new jobs fail closed. Record provider,
environment, scope, timestamp, job/scan IDs, test result and approver. CI mocks
are not substitutes for these real-account drills.

For secret rotation: record the current secret version identifier (never its
value), publish the replacement version, promote it to AWSCURRENT, launch a new
job and verify it authenticates using the new credential, then revoke the old
credential and verify the old identity cannot be used. Repeat for Azure and
GCP secret values stored in the configured secret manager. For PostgreSQL DSN
rotation, update the secret and roll API/worker processes; verify readiness and
a tenant-scoped read/write transaction before revoking the old database login.
Capture evidence and rollback steps. This repository re-resolves provider
secrets per job but does not itself rotate credentials or orchestrate rollout.
