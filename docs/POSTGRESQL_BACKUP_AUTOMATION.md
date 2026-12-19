# Automated PostgreSQL backup scheduling and alerting

This phase adds operator-deployable automation templates:

- `scripts/postgres_backup_offsite.sh`: creates a logical PostgreSQL backup using the existing validated backup utility, encrypts the dump and manifest client-side with age, uploads both to a dedicated S3 prefix with SSE-KMS, and verifies S3 metadata.
- `scripts/postgres_backup_healthcheck.sh`: checks the age of the latest encrypted base backup and PostgreSQL `pg_stat_archiver`; publishes an SNS alert and exits non-zero when a check fails.
- systemd service/timer templates for daily backup and 15-minute health checks.

## Install and configure

Install AWS CLI v2, PostgreSQL client tools, age, jq, and the repository scripts under `/opt/zentrax/scripts`. Create a dedicated unprivileged `zentrax-backup` OS account. Store environment files as root-owned mode 0600 files; never commit them.

Backup environment file `/etc/zentrax/backup.env`:

```bash
ZENTRAX_POSTGRES_DSN=postgresql://BACKUP_ROLE:REDACTED@db.internal:5432/zentrax
ZENTRAX_BACKUP_S3_BUCKET=company-zentraX-dr
ZENTRAX_BACKUP_S3_PREFIX=postgres/production
ZENTRAX_BACKUP_AGE_RECIPIENT=age1...
ZENTRAX_BACKUP_KMS_KEY_ARN=arn:aws:kms:REGION:ACCOUNT:key/KEY-ID
AWS_REGION=us-east-1
```

Monitoring environment file `/etc/zentrax/backup-monitor.env`:

```bash
ZENTRAX_POSTGRES_DSN=postgresql://MONITOR_ROLE:REDACTED@db.internal:5432/zentrax
ZENTRAX_BACKUP_S3_BUCKET=company-zentraX-dr
ZENTRAX_BACKUP_S3_PREFIX=postgres/production
ZENTRAX_BACKUP_MAX_AGE_HOURS=26
ZENTRAX_BACKUP_ALERT_SNS_TOPIC_ARN=arn:aws:sns:REGION:ACCOUNT:zentrax-backup-alerts
AWS_REGION=us-east-1
```

The backup role must be approved for a complete database backup; a normal tenant-scoped application role is not sufficient. The monitor role needs read access to `pg_stat_archiver`. Use workload identity/instance roles and restrict S3/KMS/SNS permissions to the exact resources. The age private identity is not needed on the backup host; keep it in a separate recovery custody process.

Install the unit files from `deploy/systemd/` into `/etc/systemd/system/`, then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now zentrax-postgres-backup.timer
sudo systemctl enable --now zentrax-backup-healthcheck.timer
systemctl list-timers 'zentrax-*'
```

Run an initial manual backup and health check before enabling the timers. Review logs with `journalctl -u zentrax-postgres-backup.service` and `journalctl -u zentrax-backup-healthcheck.service`.

## What is monitored

- Existence and age of the newest S3 base-backup object.
- WAL archiver failure timestamp newer than the last successful archive.
- Alert delivery through a configured SNS topic.

## Limits and required production work

- This checks S3 object presence/age and PostgreSQL's archiver status; it does not decrypt and restore the latest off-site backup automatically, validate every WAL segment, or prove PITR continuity.
- SNS delivery, IAM policy, S3 lifecycle/Object Lock, bucket versioning, KMS key policy, age key custody, and host scheduling must be provisioned and tested by the operator.
- The script currently expects GNU date and AWS CLI v2 on Linux.
- A successful scheduled upload is not a recovery drill. Perform isolated restore/PITR drills, measure RPO/RTO, and alert on failed drills and missing WAL ranges.
- Configure a separate monitoring path for host-down/network outages; a local timer cannot alert if the host itself is unavailable.
