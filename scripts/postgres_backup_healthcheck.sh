#!/usr/bin/env bash
# Check latest encrypted backup age and PostgreSQL WAL archiver health.
set -Eeuo pipefail
: "${ZENTRAX_BACKUP_S3_BUCKET:?Set dedicated backup bucket}"
: "${ZENTRAX_BACKUP_S3_PREFIX:?Set backup prefix}"
: "${ZENTRAX_BACKUP_MAX_AGE_HOURS:=26}"
: "${ZENTRAX_BACKUP_ALERT_SNS_TOPIC_ARN:?Set SNS alert topic ARN}"
: "${ZENTRAX_POSTGRES_DSN:?Set monitoring DSN with pg_stat_archiver access}"
: "${AWS_REGION:?Set AWS_REGION}"
command -v aws >/dev/null
command -v psql >/dev/null
command -v jq >/dev/null

if ! [[ "$ZENTRAX_BACKUP_MAX_AGE_HOURS" =~ ^[1-9][0-9]*$ ]]; then
  echo "ZENTRAX_BACKUP_MAX_AGE_HOURS must be a positive integer." >&2
  exit 2
fi

errors=()
# Contents is absent for an empty bucket. Default it to [] before sorting so
# the JMESPath expression returns None instead of failing the whole check.
latest="$(aws s3api list-objects-v2 \
  --bucket "$ZENTRAX_BACKUP_S3_BUCKET" \
  --prefix "${ZENTRAX_BACKUP_S3_PREFIX%/}/base/" \
  --query 'sort_by(Contents || `[]`, &LastModified)[?ends_with(Key, `backup.dump.age`)] | [-1].LastModified' \
  --output text)"
if [[ -z "$latest" || "$latest" == "None" ]]; then
  errors+=("No encrypted base backup object found in S3.")
else
  latest_epoch="$(date -d "$latest" +%s)"
  now_epoch="$(date -u +%s)"
  age_seconds="$(( now_epoch - latest_epoch ))"
  max_age_seconds="$(( ZENTRAX_BACKUP_MAX_AGE_HOURS * 3600 ))"
  if (( age_seconds > max_age_seconds )); then
    age_hours="$(( age_seconds / 3600 ))"
    errors+=("Latest encrypted backup is ${age_hours} hours old; maximum is ${ZENTRAX_BACKUP_MAX_AGE_HOURS}.")
  fi
fi

# Compare epoch values, not localized timestamptz text representations.
# This avoids incorrect lexical ordering across timezone/format variations.
archiver="$(psql "$ZENTRAX_POSTGRES_DSN" -X -v ON_ERROR_STOP=1 -At -F '|' -c \
  "SELECT COALESCE(last_archived_wal,''), COALESCE(extract(epoch FROM last_archived_time)::bigint,0), COALESCE(last_failed_wal,''), COALESCE(extract(epoch FROM last_failed_time)::bigint,0), failed_count FROM pg_stat_archiver")"
IFS='|' read -r last_wal last_epoch failed_wal failed_epoch failed_count <<< "$archiver"
if [[ "${failed_epoch:-0}" =~ ^[0-9]+$ && "${last_epoch:-0}" =~ ^[0-9]+$ ]] &&
   (( failed_epoch > last_epoch )); then
  errors+=("WAL archiver reports a failure newer than the last successful archive: $failed_wal (epoch $failed_epoch).")
fi

if [[ "${#errors[@]}" -gt 0 ]]; then
  message="$(printf '%s\\n' "${errors[@]}")"
  aws sns publish --topic-arn "$ZENTRAX_BACKUP_ALERT_SNS_TOPIC_ARN" \
    --subject "ZentraX PostgreSQL backup health alert" --message "$message" >/dev/null
  printf '%s\\n' "$message" >&2
  exit 1
fi
echo "Backup health OK. Latest backup: $latest; last archived WAL: ${last_wal:-none}; cumulative archiver failures: $failed_count."
