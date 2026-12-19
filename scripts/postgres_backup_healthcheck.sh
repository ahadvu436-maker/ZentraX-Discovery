#!/usr/bin/env bash
# Check latest encrypted base-backup age and PostgreSQL WAL archiver health.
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

errors=()
latest="$(aws s3api list-objects-v2 \
  --bucket "$ZENTRAX_BACKUP_S3_BUCKET" \
  --prefix "${ZENTRAX_BACKUP_S3_PREFIX%/}/base/" \
  --query 'reverse(sort_by(Contents[?ends_with(Key, `backup.dump.age`)], &LastModified))[0].LastModified' \
  --output text)"
if [[ -z "$latest" || "$latest" == "None" ]]; then
  errors+=("No encrypted base backup object found in S3.")
else
  latest_epoch="$(date -d "$latest" +%s)"
  now_epoch="$(date -u +%s)"
  age_hours="$(( (now_epoch - latest_epoch) / 3600 ))"
  if (( age_hours > ZENTRAX_BACKUP_MAX_AGE_HOURS )); then
    errors+=("Latest encrypted base backup is ${age_hours} hours old; maximum is ${ZENTRAX_BACKUP_MAX_AGE_HOURS}.")
  fi
fi

archiver="$(psql "$ZENTRAX_POSTGRES_DSN" -X -v ON_ERROR_STOP=1 -At -F '|' -c \
  "SELECT COALESCE(last_archived_wal,''), COALESCE(last_archived_time::text,''), COALESCE(last_failed_wal,''), COALESCE(last_failed_time::text,''), failed_count FROM pg_stat_archiver")"
IFS='|' read -r last_wal last_time failed_wal failed_time failed_count <<< "$archiver"
if [[ -n "$failed_time" && ( -z "$last_time" || "$failed_time" > "$last_time" ) ]]; then
  errors+=("WAL archiver reports a failure newer than the last successful archive: $failed_wal at $failed_time.")
fi
if [[ "${#errors[@]}" -gt 0 ]]; then
  message="$(printf '%s\n' "${errors[@]}")"
  aws sns publish --topic-arn "$ZENTRAX_BACKUP_ALERT_SNS_TOPIC_ARN" \
    --subject "ZentraX PostgreSQL backup health alert" --message "$message" >/dev/null
  printf '%s\n' "$message" >&2
  exit 1
fi
echo "Backup health OK. Latest base backup: $latest; last archived WAL: ${last_wal:-none}; cumulative archiver failures: $failed_count."
