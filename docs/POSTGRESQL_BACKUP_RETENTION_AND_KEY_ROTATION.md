# PostgreSQL backup retention and encryption-key rotation

This runbook defines the controls operators must approve before enabling automated retention or rotating keys. It does not impose one universal retention duration: contractual, regulatory, privacy, and customer recovery requirements differ.

## 1. Retention policy

For each tenant and data classification, record and approve:

- Required recovery window and measured recovery-point objective (RPO) / recovery-time objective (RTO).
- Daily logical backup retention, physical base-backup retention, and continuous WAL retention.
- Monthly/annual archive requirements, legal holds, deletion deadlines, and data-residency restrictions.
- Accountable data owner, approver, storage account, bucket/prefix, and alert destination.

A retained PITR target needs a usable base backup plus an unbroken WAL sequence through that target. Do not expire WAL merely because it is older than the newest base backup. Calculate dependencies first, then retain the base backup and all WAL needed for the full approved recovery window.

Use a dedicated backup account and bucket where feasible. Deny application roles permission to delete backups or change lifecycle/Object Lock settings. Enable bucket versioning and, where approved, S3 Object Lock with a documented mode and period. Compliance mode may be impossible to shorten before expiry; legal and security owners must approve it before activation. Scope lifecycle rules to dedicated backup prefixes and test them in a non-production bucket.

Never apply lifecycle deletion until a restore drill proves the remaining base backups and WAL satisfy the approved recovery window. Alert on missing backups, stale WAL, failed uploads, unexpected deletion, and retention-policy drift.

## 2. AWS KMS key lifecycle

- Use a customer-managed KMS key with least-privilege workload identity; separate backup writers, restore operators, and key administrators.
- Enable and document KMS key rotation where supported. Automatic KMS key-material rotation is transparent to existing KMS ciphertext; it does not replace access-policy review, restore tests, or a plan for key disablement/deletion.
- Do not disable or schedule deletion of a KMS key while retained S3 objects still depend on it. Inventory encrypted objects and key identifiers before migration.
- For migration, grant the restore role access to old and new keys, re-encrypt a representative backup, verify metadata and an isolated restore, then migrate retained objects. Keep the old key enabled until all required objects are re-encrypted or expired under the approved policy.
- Test exact S3/KMS permissions in a staging account. CI mocks do not prove AWS authorization or KMS behavior.

## 3. age recipient / identity rotation

The age recipient for new backups and the private identity used for restores are separate secrets.

1. Generate a new recipient/identity pair in an approved secrets-management environment. Never put private identities in Git, CI logs, shell history, or the application database.
2. Add the new recipient to backup-writer configuration while retaining the old recipient for the transition period. If old archives must become decryptable only by the new identity, plan explicit re-encryption.
3. Verify a new backup can be decrypted by the designated recovery operator using the new identity, then perform an isolated restore.
4. Re-encrypt retained archives where policy requires it; verify each archive's plaintext SHA-256 against trusted metadata and sample-restore across the retention window.
5. Retire the old identity only after inventory proves no retained backup needs it, the recovery owner signs off, and legal-hold/retention obligations are satisfied.

Maintain dual control for identity access and record issuance, rotation, recovery, and retirement in the protected audit system. Test a break-glass process without exposing key material.

## 4. Required evidence before production

- Approved per-tenant retention matrix and legal/privacy review.
- Separate backup-account controls and tested least-privilege IAM/KMS policies.
- Successful staging upload, checksum verification, download, decryption, pg_verifybackup, and PITR restore.
- Measured RPO/RTO and WAL continuity across the full recovery window.
- Alert delivery, lifecycle-policy, key-rotation, and access-review evidence.
- Named operators, recovery authorization, escalation path, and periodic drill schedule.

Local CI tests validate script behavior with mocked AWS/age commands and a local PostgreSQL PITR drill. They do not prove live S3, KMS, IAM, age-key custody, lifecycle retention, or customer production recovery.
