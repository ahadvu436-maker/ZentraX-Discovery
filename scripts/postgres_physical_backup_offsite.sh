#!/usr/bin/env bash
# Create an encrypted PostgreSQL physical base backup and upload it to S3.
set -Eeuo pipefail
umask 077
: "${ZENTRAX_POSTGRES_DSN:?Set ZENTRAX_POSTGRES_DSN}"
: "${ZENTRAX_PHYSICAL_S3_BUCKET:?Set dedicated physical-backup bucket}"
: "${ZENTRAX_PHYSICAL_S3_PREFIX:?Set physical-backup prefix}"
: "${ZENTRAX_PHYSICAL_AGE_RECIPIENT:?Set age public recipient}"
: "${ZENTRAX_PHYSICAL_KMS_KEY_ARN:?Set customer-managed KMS key ARN}"
: "${AWS_REGION:?Set AWS_REGION}"
for bin in pg_basebackup pg_verifybackup psql age aws tar sha256sum; do command -v "$bin" >/dev/null; done
[[ "$ZENTRAX_PHYSICAL_S3_PREFIX" != /* && "$ZENTRAX_PHYSICAL_S3_PREFIX" != *..* ]] || { echo "Unsafe S3 prefix." >&2; exit 2; }

tmp="$(mktemp -d)"
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT
pg_basebackup --dbname="$ZENTRAX_POSTGRES_DSN" --pgdata="$tmp/base" --format=plain --wal-method=stream --checkpoint=fast --progress --no-password
pg_verifybackup "$tmp/base"

server_num="$(psql "$ZENTRAX_POSTGRES_DSN" -X -v ON_ERROR_STOP=1 -Atc 'SHOW server_version_num')"
server_major="$((server_num / 10000))"
for tool in pg_basebackup pg_verifybackup; do
  version="$("$tool" --version)"
  major="$(printf '%s' "$version" | sed -E 's/.* ([0-9]+)(\..*)?$/\1/')"
  [[ "$major" == "$server_major" ]] || { echo "$tool major version $major does not match server $server_major." >&2; exit 2; }
done
created_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
system_id="$(psql "$ZENTRAX_POSTGRES_DSN" -X -v ON_ERROR_STOP=1 -Atc 'SELECT system_identifier FROM pg_control_system()')"
python - "$tmp/base/zentrax-backup-metadata.json" "$created_at" "$server_major" "$system_id" <<'PY'
import json, pathlib, sys
path, created, major, system_id = sys.argv[1:]
pathlib.Path(path).write_text(json.dumps({
    "format": "postgresql-physical-basebackup",
    "created_at": created,
    "postgresql_major": int(major),
    "system_identifier": system_id,
    "backup_manifest": "backup_manifest",
    "wal_method": "stream",
}, sort_keys=True, indent=2) + "\n")
PY
tar -C "$tmp" -czf "$tmp/physical-basebackup.tar.gz" base
age -r "$ZENTRAX_PHYSICAL_AGE_RECIPIENT" -o "$tmp/physical-basebackup.tar.gz.age" "$tmp/physical-basebackup.tar.gz"
digest="$(sha256sum "$tmp/physical-basebackup.tar.gz" | awk '{print $1}')"
key="${ZENTRAX_PHYSICAL_S3_PREFIX%/}/base/physical-$(date -u +%Y%m%dT%H%M%SZ)-$$.tar.gz.age"
aws s3api put-object --bucket "$ZENTRAX_PHYSICAL_S3_BUCKET" --key "$key" --body "$tmp/physical-basebackup.tar.gz.age" --server-side-encryption aws:kms --ssekms-key-id "$ZENTRAX_PHYSICAL_KMS_KEY_ARN" --if-none-match '*' --metadata "sha256=$digest" >/dev/null
uploaded="$(aws s3api head-object --bucket "$ZENTRAX_PHYSICAL_S3_BUCKET" --key "$key" --query Metadata.sha256 --output text)"
[[ "$uploaded" == "$digest" ]] || { echo "Uploaded physical backup metadata verification failed." >&2; exit 1; }
echo "Encrypted physical base backup uploaded: s3://$ZENTRAX_PHYSICAL_S3_BUCKET/$key"
echo "Plaintext archive SHA-256: $digest"
