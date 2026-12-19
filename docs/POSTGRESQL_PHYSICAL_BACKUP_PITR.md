# PostgreSQL physical base backup and PITR

This phase adds an encrypted offsite physical base-backup path and an isolated PITR integration drill.

## Physical backup to S3

`scripts/postgres_physical_backup_offsite.sh`:
- Uses a PostgreSQL-major-version-matched `pg_basebackup` with streamed WAL.
- Runs `pg_verifybackup` before publishing.
- Records PostgreSQL major version, cluster system identifier, creation time, and backup manifest inside the encrypted archive.
- Encrypts the archive client-side with age, uploads with S3 SSE-KMS, uses conditional object creation, and verifies the stored SHA-256 metadata.

Required protected environment: `ZENTRAX_POSTGRES_DSN`, `ZENTRAX_PHYSICAL_S3_BUCKET`, `ZENTRAX_PHYSICAL_S3_PREFIX`, `ZENTRAX_PHYSICAL_AGE_RECIPIENT`, `ZENTRAX_PHYSICAL_KMS_KEY_ARN`, and `AWS_REGION`. Use workload identity/instance roles, never long-lived keys in files or command history. The database role needs replication privilege and the source must permit replication connections.

## Restore

`scripts/postgres_physical_restore.sh S3_OBJECT_KEY /new/PGDATA` downloads, checks metadata and SHA-256, decrypts, checks archive paths, extracts to a staging directory, runs `pg_verifybackup`, and moves the verified data directory into a path that did not previously exist. It refuses to overwrite an existing target.

The restore host must have a matching PostgreSQL major version and the required age identity. After restore, configure PostgreSQL's `restore_command` to retrieve the continuous WAL archive, create `recovery.signal`, set an approved `recovery_target_time` or LSN, and validate the recovery before cutover. This helper does not configure production recovery automatically.

## Automated PITR drill

`scripts/postgres_pitr_drill.sh` creates two temporary local clusters, takes and verifies a physical base backup, archives WAL locally, writes one row before and one after a recovery target, then restores to that target. It asserts the pre-target row exists and the post-target row does not. It removes only its own temporary test directory on exit.

This is a CI integration drill, not proof of a customer's AWS/S3/KMS configuration, backup-account isolation, production RPO/RTO, or operational readiness. Run a separate customer-approved restore drill in an isolated account/host before production use. Define retention, legal hold, key rotation, access reviews, and restore authorization.
