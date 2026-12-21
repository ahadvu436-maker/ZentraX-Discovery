# Cloud provider authorization and credential setup

ZentraX Discovery performs read-only inventory through each provider's public control-plane APIs. It does not connect to customer laptops, private LANs, or local IP addresses. No provider secret is entered into the browser or stored in the authorization-grant table.

## Required sequence

1. The customer administrator approves a specific provider account and exact scope in writing.
2. A platform operator provisions a tenant-bound server-side identity binding and the referenced secret in AWS Secrets Manager.
3. A tenant owner creates a grant through `POST /api/v1/cloud-discovery/grants`. The API forces the action set to `inventory.read`, validates the scope, and appends the grant event to the tenant audit chain.
4. An analyst or owner queues discovery through `POST /api/v1/cloud-discovery`. The requested provider and scope must exactly match the active grant.
5. The worker retrieves credentials server-side, executes read-only provider calls, and persists inventory, dependencies, risks, backup evidence, collection errors and limitations in PostgreSQL.

The `authorization_reference` and `approved_by` fields are audit references, not cryptographic proof of consent. Retain the signed customer authorization in the customer's contract/evidence system and put its stable identifier in `authorization_reference`.

## Server-side binding configuration

`ZENTRAX_CLOUD_IDENTITY_BINDINGS` is a JSON array in the worker's managed environment. Example placeholders only:

```json
[
  {
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "provider": "aws",
    "credential_reference": "vault://tenant-111/aws-readonly",
    "role_arn": "arn:aws:iam::123456789012:role/ZentraXDiscoveryReadOnly",
    "external_id_secret_arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:zentrax-external-id-AbCdEf"
  },
  {
    "tenant_id": "22222222-2222-4222-8222-222222222222",
    "provider": "azure",
    "credential_reference": "vault://tenant-222/azure-reader",
    "azure_tenant_id": "00000000-0000-4000-8000-000000000000",
    "azure_client_id": "00000000-0000-4000-8000-000000000001",
    "client_secret_arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:azure-client-secret-AbCdEf"
  },
  {
    "tenant_id": "33333333-3333-4333-8333-333333333333",
    "provider": "gcp",
    "credential_reference": "vault://tenant-333/gcp-asset-viewer",
    "service_account_secret_arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:gcp-service-account-AbCdEf"
  }
]
```

The example identifiers are not real credentials. Replace them with customer-specific values. The worker workload identity needs narrowly scoped `secretsmanager:GetSecretValue` for only the configured secret ARNs. Do not commit real binding values or secret contents.

## AWS

- Customer creates a dedicated IAM role with trust restricted to the ZentraX workload principal and a unique external ID.
- Store the external ID as a Secrets Manager secret; store only its ARN in the binding.
- Grant only the read actions used by the collector: EC2 describe operations, RDS `DescribeDBInstances`, S3 `ListAllMyBuckets` and bucket configuration reads (`GetBucketPublicAccessBlock`, `GetBucketPolicyStatus`, `GetBucketAcl`, `GetBucketLocation`, `GetEncryptionConfiguration`, `GetBucketVersioning`), and AWS Backup list/get operations (`ListBackupPlans`, `GetBackupPlan`, `ListBackupVaults`, `ListRecoveryPointsByBackupVault`).
- The worker calls STS `AssumeRole` and checks `GetCallerIdentity` against the approved 12-digit account ID.
- Approve exact AWS regions. S3 bucket listing is account-wide and is explicitly documented as such.

## Azure

- Create a dedicated service principal for discovery and store its client secret in Secrets Manager.
- Assign the minimum read-only Resource Graph/Reader permissions at only the approved subscription scopes.
- Enable Azure Resource Graph for the subscriptions.
- The grant must contain valid subscription UUIDs; the scan request must match the grant exactly.

## Google Cloud

- Create a dedicated service account and store its service-account JSON in Secrets Manager.
- Enable Cloud Asset Inventory and grant only the required read-only Cloud Asset Inventory search permission (for example, the Cloud Asset Viewer role) on the approved projects.
- The worker requests the `cloud-platform.read-only` OAuth scope.
- The grant must contain valid GCP project IDs; the scan request must match the grant exactly.

## Network and operational constraints

- No customer local IP, localhost address, or customer LAN route is used for discovery.
- The worker makes outbound HTTPS calls to AWS, Azure and Google Cloud control-plane APIs using server-side identities.
- If a customer requires private endpoints or source-IP allowlisting, agree the worker's managed egress path with that customer. This is an optional network policy, not a substitute for the grant or cloud identity.
- API and worker services are reachable inside the private Compose network by service DNS names. Put the API behind an authenticated TLS reverse proxy/private load balancer.
- Provider API failures are persisted as collection errors. Missing inventory must never be interpreted as proof that a resource does not exist.
- A backup configuration record is not a restore test; actual restore and RPO/RTO validation require customer-approved recovery exercises.
