# PostgreSQL backup and disaster recovery

The repository includes two guarded operator utilities:

- `scripts/postgres_backup.sh` creates a PostgreSQL custom-format archive, validates that PostgreSQL can read the archive, and writes a SHA-256 sidecar plus a JSON manifest.
- `scripts/postgres_restore.sh` validates the checksum, manifest, and archive before restoring into a **different, empty** database. It requires an explicit confirmation variable and refuses to overwrite existing database objects.

## Create a backup

Use a PostgreSQL backup-capable role with access to every required tenant's data. A runtime tenant API role subject to RLS is not sufficient for a complete database backup.

```bash
export ZENTRAX_POSTGRES_DSN='postgresql://BACKUP_ROLE:...@DB_HOST:5432/zentrax'
bash scripts/postgres_backup.sh /secure/encrypted-volume/zentrax-$(date -u +%Y%m%dT%H%M%SZ).dump
```

The script requires the `pg_dump` major version to match the source server major version. The manifest records that server major version so the restore utility can require matching `pg_restore` and target-server versions; this avoids silently attempting an unsupported cross-major restore.\n\nThe script creates three files:

- `.dump`: PostgreSQL custom-format archive.
- `.dump.sha256`: SHA-256 checksum.
- `.dump.manifest.json`: format, source database name, creation time, pg_dump version, archive name, and checksum.

The archive is written with restrictive file permissions (subject to the parent directory's permissions). **The archive is not encrypted by this script.** Store it only on an encrypted volume with tightly restricted access, or encrypt it with an approved organization-managed mechanism before off-host transfer. Never place backups in a public repository, web root, or unencrypted shared storage. Protect the DSN and shell history; use a managed secret source rather than embedding passwords in scripts.

For off-site resilience, copy the verified archive and sidecars to a separately administered backup account or vault, using customer-approved encryption, retention lock, and access logging. A local backup alone does not protect against loss of the database host or region.

## Restore into a separate database

Provision an empty target database first. Use an authorized database administrator role capable of creating schema objects and extensions.

```bash
export ZENTRAX_RESTORE_DSN='postgresql://RESTORE_ADMIN:...@DB_HOST:5432/zentrax_restore'
export ZENTRAX_RESTORE_CONFIRM=YES
bash scripts/postgres_restore.sh /secure/encrypted-volume/zentrax-20261219T120000Z.dump
```

The restore utility:
1. Requires the archive, checksum, and manifest.
2. Verifies SHA-256 and manifest consistency.
3. Checks the PostgreSQL archive table of contents and matching PostgreSQL major versions.
4. Refuses a target database with the same name as the source.
5. Refuses a target containing user tables, views, sequences, or foreign tables.
6. Restores in one transaction with `--no-owner --no-acl`; it does not run destructive `--clean` operations.

The utility deliberately does not restore PostgreSQL cluster globals (roles, memberships, tablespaces, or server configuration). It also omits original object ownership and grants. Before application cutover, recreate the least-privilege runtime roles, reapply required grants, verify extensions and policies, and restore secret-manager/identity configuration independently. Do not run the application against the restored database until these checks pass.

## Recovery drill and CI evidence

The PostgreSQL 16 CI job now:
- Runs shell syntax checks on both utilities.
- Takes a backup after integration tests have inserted tenant, scan, job, and audit data.
- Restores the archive into a newly created, isolated database.
- Checks restored tenant and scan/audit row counts.
- Confirms forced row-level security on tenant tables and the append-only audit trigger survived the round trip.

This is an automated schema/data restore drill against an ephemeral PostgreSQL 16 service. It is not a production recovery-time objective (RTO) or recovery-point objective (RPO) measurement, does not test encrypted off-site backup retrieval, and does not validate customer-managed roles, network, secrets, or a real AWS backup vault.

## Operational requirements still outstanding

- Schedule backups at a customer-approved cadence and define RPO/RTO per tenant and workload.
- Encrypt backups before leaving the protected host; keep encryption keys in a separate managed key system.
- Replicate to a separate account/region with immutable retention and alert on missed backups.
- Monitor backup age, size, checksum, archive validation, and restore failures.
- Perform periodic restore drills into isolated infrastructure and record the measured recovery time.
- Test point-in-time recovery (PITR) with PostgreSQL base backups and WAL archiving; the custom-format logical dump is not PITR.
- Define retention, legal hold, deletion, and tenant offboarding procedures.

A successful CI restore drill is evidence that this archive can be restored in the tested environment. It does not by itself establish production disaster recovery readiness.
