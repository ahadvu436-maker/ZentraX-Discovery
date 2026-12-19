# AWS cloud discovery API (controlled rollout)

This opt-in integration path is available only to UUID-backed tenants with PostgreSQL,
an active customer-approved grant, and a server-side AWS role binding. It performs
read-only inventory discovery; it does not remediate or mutate customer resources.

## Runtime prerequisites

Apply migrations in order:
- `001_initial_postgresql.sql`
- `002_cloud_authorization_grants.sql`
- `003_cloud_discovery_jobs.sql`
- `004_audit_chain_append_only.sql`

Configure `ZENTRAX_POSTGRES_DSN` for a non-superuser PostgreSQL role with RLS enabled.
The runtime role needs SELECT/INSERT/UPDATE on scans, assets, and cloud_discovery_jobs;
SELECT/INSERT on audit_events; and USAGE on the audit_events_id_seq sequence. It must
not own the tables, be a superuser, or have BYPASSRLS. Do not grant UPDATE or DELETE
on audit_events.

Configure `ZENTRAX_TENANT_API_KEY_HASHES` with SHA-256 API-key hashes mapped to UUID
tenant IDs, and `ZENTRAX_TENANT_ROLES` with the corresponding tenant set to `owner`
for this sensitive operation. Install `requirements-cloud.txt`.

Configure `ZENTRAX_CLOUD_IDENTITY_BINDINGS` as a JSON array of server-side bindings:

```json
[
  {
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "provider": "aws",
    "credential_reference": "vault://tenant-uuid/aws-readonly",
    "role_arn": "arn:aws:iam::123456789012:role/ZentraXReadOnly",
    "external_id_secret_arn": "arn:aws:secretsmanager:us-east-1:111122223333:secret:tenant-a-external-id-AbCdEf"
  }
]
```

The external ID value is fetched at runtime from the configured AWS Secrets Manager
secret ARN using the ZentraX workload identity. Grant that identity only
`secretsmanager:GetSecretValue` on exact secret ARNs and `sts:AssumeRole` on approved
customer roles. The customer role trust policy must require the external ID and trust
only the ZentraX workload identity. Review the customer role permission policy and
restrict it to the read-only inventory actions required by the collector. Never put
external ID values or cloud credentials in requests, source control, or logs.

## Enqueue and poll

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

The API loads the grant for the authenticated tenant, validates exact provider and
scope, then creates the PostgreSQL scan and job in one transaction. It returns
HTTP 202 with `job_id` and `scan_id`. Poll
`GET /api/v1/cloud-discovery/jobs/{job_id}` using the same tenant API key. Other
tenants receive no job details.

Run a worker process for each tenant using the same deployment environment and
PostgreSQL runtime credentials:

```bash
ZENTRAX_WORKER_TENANT_ID=<tenant-uuid> python -m backend.app.cloud_discovery_worker
```

The worker is tenant-scoped. Concurrent workers for one tenant use PostgreSQL
`FOR UPDATE SKIP LOCKED`; jobs have bounded retries, a ten-minute lease, heartbeat
renewal, and worker-ID fencing. The queue is PostgreSQL-backed and does not require
Redis or Celery. A tenant worker supervisor, cancellation, dead-letter tooling, and
queue metrics are not yet implemented.

## Tamper-evident audit ledger

Cloud job creation, start, retry, lease expiry, success, partial completion, and
terminal failure append audit events in the same PostgreSQL transaction as the
corresponding state transition. Each tenant has an independent SHA-256 hash chain.
A transaction-scoped PostgreSQL advisory lock serializes concurrent writes per
tenant; each event commits the previous event hash, canonical event fields, and
database timestamp.

Migration 004 installs a database trigger that rejects UPDATE and DELETE on
`audit_events`. The runtime role is granted SELECT/INSERT only. Read events with
`GET /api/v1/cloud-discovery/audit/events?limit=100` and verify the complete tenant
chain with `GET /api/v1/cloud-discovery/audit/verify`; both endpoints require
`audit:read`. A valid result proves that the stored chain is internally consistent
from its first retained event. It does not prove that an authorized administrator
or database superuser never altered the database, nor does it provide an external
immutable backup or independent timestamp attestation.

## Current limitations

- AWS STS AssumeRole is the only implemented live provider adapter. Azure and GCP
  remain fail-closed until tenant-isolated identity adapters are built and reviewed.
- The audit ledger is append-only for the application role, but production-grade
  external anchoring, retention/export, alerting, and independent backup are still
  required to strengthen protection against privileged database compromise.
- CI validates PostgreSQL migrations, tenant RLS, audit append/verify behavior, and
  mocked provider identity. It does not prove a real customer AWS trust policy,
  customer IAM permissions, live account scan, production secret manager, or
  production deployment.
- The broader application still has demo/SQLite paths. This PostgreSQL cloud
  discovery path is opt-in and does not mean the whole platform is production-ready.


## External immutable audit anchoring (AWS S3 Object Lock)

External anchoring is an opt-in second trust boundary. A tenant-scoped one-shot worker
verifies the complete PostgreSQL audit chain, reads its current head, and writes a
small signed-by-hash JSON checkpoint to a dedicated S3 bucket. The checkpoint
contains the tenant UUID, highest event ID, event hash, previous hash, event
timestamp, anchor timestamp, and retention deadline. It does not export full audit
event content or customer cloud inventory.

### Bucket and key setup (operator action required)

Create a dedicated S3 bucket with **Object Lock enabled at bucket creation** and
versioning enabled. Choose the AWS region and customer retention period before
creating the bucket. Object Lock COMPLIANCE retention is intentionally difficult
to reverse; objects cannot be overwritten or deleted before the retention deadline,
including by the account root user. Test the policy in a non-production bucket
first and obtain legal/compliance approval for the retention period.

Use a dedicated KMS customer-managed key. Configure the ZentraX workload identity
with least-privilege access limited to the exact bucket prefix and KMS key:
- `s3:GetBucketVersioning` and `s3:GetBucketObjectLockConfiguration` on the bucket.
- `s3:PutObject` and `s3:PutObjectRetention` on
  `arn:aws:s3:::BUCKET/zentrax-audit/v1/*`.
- `s3:GetObject` and `s3:GetObjectVersion` on the same prefix for verification.
- `kms:GenerateDataKey` and `kms:Decrypt` on the dedicated KMS key, with a
  compatible key policy.

The application checks that bucket versioning and Object Lock are enabled before
writing. It explicitly requests SSE-KMS encryption, COMPLIANCE mode, and a
retention deadline. It fails closed if these controls are unavailable. The code
does not create buckets, change bucket policies, configure lifecycle rules, or
weaken existing retention settings.

Configure:
- `ZENTRAX_AUDIT_ANCHOR_BUCKET`: dedicated Object Lock bucket name.
- `AWS_REGION` (or `AWS_DEFAULT_REGION`): bucket region.
- `ZENTRAX_AUDIT_ANCHOR_KMS_KEY_ID`: customer-managed KMS key ID or ARN.
- `ZENTRAX_AUDIT_ANCHOR_RETENTION_DAYS`: integer from 1 to 36500; default 365.
- `ZENTRAX_POSTGRES_DSN`: non-superuser tenant-scoped PostgreSQL connection.

Apply migration `005_audit_external_anchors.sql`. Grant the runtime role SELECT and
INSERT on `audit_external_anchors`; do not grant UPDATE or DELETE. Use AWS workload
identity (for example, an ECS task role, EKS IRSA, or EC2 instance profile); do not
store long-lived AWS access keys in application configuration.

### Run and verify

Run one isolated worker invocation per tenant, scheduled externally (for example,
by a tenant-specific deployment job or scheduler):

```bash
ZENTRAX_WORKER_TENANT_ID=<tenant-uuid> python -m backend.app.audit_anchor_worker
```

The worker is one-shot and does not enumerate tenants. It verifies the chain before
anchoring and refuses to upload if verification fails. Deterministic object keys
make retries recoverable if the S3 upload succeeds but PostgreSQL metadata writing
fails. The PostgreSQL anchor registry stores the exact S3 version ID and retention
deadline.

Tenant-authenticated endpoints (requires `audit:read`):
- `GET /api/v1/cloud-discovery/audit/anchors?limit=50`
- `GET /api/v1/cloud-discovery/audit/anchors/verify`

The verification endpoint checks the latest recorded S3 object version, its
COMPLIANCE retention, object digest metadata, tenant identity, event ID, and event
hash against PostgreSQL. It does not yet perform scheduled reconciliation of every
historical anchor or automatically alert on missed anchoring intervals.

### Security and operational boundaries

External S3 Object Lock makes previously written checkpoints independently
retained outside the PostgreSQL database. It does not make the application, AWS
account, KMS key, or workload identity invulnerable. Separate AWS-account
administration, KMS key governance, monitoring, recovery tests, and retention
oversight are still required. If the S3 bucket or KMS key is unavailable, anchoring
fails and must be retried; normal scan jobs are not blocked by this optional
anchoring worker.

CI uses mocked S3 clients and a real PostgreSQL 16 service to test registry RLS.
It does not contact a live AWS account, create a real Object Lock bucket, validate
customer IAM policies, or prove production retention configuration.
