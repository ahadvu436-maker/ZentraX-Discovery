# Encrypted PostgreSQL WAL archiving and PITR

This phase adds two operator-invoked helpers for PostgreSQL's native `archive_command` and `restore_command`:

- `scripts/postgres_wal_archive.sh`: encrypts one completed WAL segment with age (recipient/public-key encryption), uploads it to a dedicated S3 prefix using SSE-KMS, and records the plaintext SHA-256 as object metadata.
- `scripts/postgres_wal_restore.sh`: retrieves a segment, decrypts it with a separately protected age identity, verifies the plaintext SHA-256, then atomically places it at PostgreSQL's requested destination.

The helpers do not create base backups, configure PostgreSQL, create S3 buckets/KMS keys, or schedule retention. They are building blocks for a separately operated PITR setup.

## Prerequisites and security

- A dedicated S3 bucket in a separately administered backup account/region, with versioning enabled, public access blocked, bucket-owner-enforced ownership, access logging, and an organization-approved retention/Object Lock policy.
- A customer-managed KMS key and narrowly scoped IAM permissions for `s3:PutObject`, `s3:GetObject`, `s3:HeadObject`, and `kms:Encrypt`/`kms:Decrypt` as appropriate. Restrict access to the dedicated bucket/prefix and key.
- Install PostgreSQL client/server tools, AWS CLI v2, and age on the database host and recovery host.
- Keep the age private identity outside the database host's backup destination; restrict it to the recovery operator and store a protected offline copy. The age recipient is public and may be present in configuration.
- Do not put credentials, private identities, or customer connection strings in command-line arguments, source control, or logs. Use workload identity/instance roles rather than long-lived AWS access keys.

S3 SSE-KMS provides server-side encryption in addition to age client-side encryption. The helper uses both. The SHA-256 metadata covers the decrypted plaintext WAL segment; it detects accidental corruption but is not a cryptographic signature. Protect bucket write permissions and the age identity.

## Configure PostgreSQL

Set the following environment for the PostgreSQL service account (use a protected environment file or secret manager, not shell history):

```bash
export AWS_REGION=us-east-1
export ZENTRAX_WAL_S3_BUCKET=company-zentrax-dr
export ZENTRAX_WAL_S3_PREFIX=postgres/production
export ZENTRAX_WAL_AGE_RECIPIENT='age1...'
export ZENTRAX_WAL_KMS_KEY_ARN='arn:aws:kms:us-east-1:123456789012:key/REPLACE-ME'
```

For PostgreSQL, configure and reload settings appropriate to the installed major version and operating system:

```conf
wal_level = replica
archive_mode = on
archive_timeout = 300
archive_command = '/opt/zentrax/scripts/postgres_wal_archive.sh "%p" "%f"'
```

The PostgreSQL service account must be able to execute the script and read its environment configuration. Monitor `pg_stat_archiver`, `last_archived_wal`, `last_failed_wal`, and PostgreSQL logs. A non-zero archive command result causes PostgreSQL to retry; the helper is idempotent for an existing segment only when its plaintext digest matches.

## Base backup and recovery

WAL files alone are not a restorable database. Take regular PostgreSQL physical base backups using `pg_basebackup` (or an approved backup product), retain the matching WAL sequence from the base backup checkpoint through the desired recovery point, and store the base backup in the same separately administered encrypted backup system. Record the PostgreSQL major version, system identifier, timeline, checkpoint/recovery metadata, and backup manifest.

On an isolated recovery host, provision a compatible PostgreSQL major version, restore a verified base backup into an empty data directory, and configure:

```conf
restore_command = 'ZENTRAX_WAL_AGE_IDENTITY_FILE=/secure/recovery/zentrax-age-identity age-placeholder'
recovery_target_time = '2026-12-19 12:00:00+00'
recovery_target_action = 'pause'
```

The `restore_command` example above is intentionally a placeholder: replace it with the actual executable invocation below, and configure the identity path in the PostgreSQL service environment:

```conf
restore_command = '/opt/zentrax/scripts/postgres_wal_restore.sh "%f" "%p"'
recovery_target_time = 'YYYY-MM-DD HH:MI:SS+00'
recovery_target_action = 'pause'
```

Create an empty `recovery.signal` in the restored data directory, start PostgreSQL, and inspect recovery logs and replay position. Validate application data, tenant RLS, audit-chain integrity, and external audit anchors before any traffic is directed to the recovered instance. Keep the original database isolated until the recovery is approved.

## Important operational limits

- This PR does not provision a bucket, KMS key, IAM policy, age identity, base-backup schedule, WAL retention lifecycle, alerting, or a production restore environment.
- A real PITR drill must prove a base backup plus continuous WAL replay to a selected timestamp on a separate host/account. CI shell syntax checks are not a PITR drill.
- Define per-customer RPO/RTO, backup cadence, retention, legal hold, key rotation, offboarding, and restore authorization. Alert on archive failures, WAL backlog, stale base backups, missing segments, and failed restore drills.
- Do not use irreversible Object Lock retention without legal/compliance approval and a non-production rehearsal.
