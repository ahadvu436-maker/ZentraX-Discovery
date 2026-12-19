# AWS cloud discovery API (controlled rollout)

This route is an opt-in, owner-only integration path. It is not enabled for tenants
whose identity is not UUID-backed or whose deployment has not configured PostgreSQL
and a server-side AWS role binding.

## Runtime prerequisites

- Apply migrations `001_initial_postgresql.sql` and `002_cloud_authorization_grants.sql`.
- Configure `ZENTRAX_POSTGRES_DSN` for a non-superuser PostgreSQL role with RLS enabled.
- Configure `ZENTRAX_TENANT_API_KEY_HASHES` with SHA-256 API-key hashes mapped to
  UUID tenant IDs, and `ZENTRAX_TENANT_ROLES` with the corresponding tenant set to
  `owner` for this sensitive operation.
- Install `requirements-cloud.txt` (includes the AWS SDK requirements).
- Configure `ZENTRAX_CLOUD_IDENTITY_BINDINGS` as a JSON array of server-side bindings:

```json
[
  {
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "provider": "aws",
    "credential_reference": "vault://tenant-uuid/aws-readonly",
    "role_arn": "arn:aws:iam::123456789012:role/ZentraXReadOnly",
    "external_id_env": "ZX_TENANT_A_AWS_EXTERNAL_ID"
  }
]
```

The external ID value must be injected into the server environment under the named
secret variable by the deployment's secret manager. Never commit it, put it in a
request, or paste it into logs. This repository's environment secret adapter is a
deployment bridge, not a substitute for a managed secret manager.

The customer role trust policy must trust only the ZentraX workload identity and
require the customer-provided external ID. The role's permission policy must be
reviewed and restricted to the exact read-only inventory actions needed by the
collector. The collector independently verifies that the assumed identity belongs
to the account recorded in the approved grant.

## Request

```http
POST /api/v1/cloud-discovery
X-API-Key: <tenant-api-key>
Content-Type: application/json
```

```json
{
  "grant_id": "customer-approved-grant-reference",
  "provider": "aws",
  "account_id": "123456789012",
  "regions": ["us-east-1"]
}
```

The API loads the grant from PostgreSQL for the authenticated tenant. The request
cannot provide a grant object, role ARN, credentials, or external ID. The exact
provider and scope must match the stored, active grant. Only the Owner role can
start a discovery run.

Successful or partial scan metadata and assets are persisted in PostgreSQL under
tenant RLS. The response is read-only and reports collector limitations. No
resource mutation or remediation operation is exposed.

## Current limitations

- This rollout implements AWS STS AssumeRole only. Azure and GCP credential
  resolution deliberately fails closed until separate tenant-isolated identity
  adapters are implemented and reviewed.
- The route is synchronous and is not yet backed by a durable job queue.
- The scan repository persists scan and asset evidence; the full audit-chain
  integration and production managed-secret-provider adapter remain separate work.
- CI proves schema, persistence, tenant RLS and mocked role-resolution behavior.
  It does not prove a customer AWS trust policy, IAM policy, live account scan,
  production secret manager, or production deployment.
