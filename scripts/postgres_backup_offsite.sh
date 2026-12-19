#!/usr/bin/env bash
# Create a logical backup, client-side encrypt it, and publish immutable S3 objects.
set -Eeuo pipefail
umask 077
: "${ZENTRAX_POSTGRES_DSN:?Set the backup-role PostgreSQL DSN}"
: "${ZENTRAX_BACKUP_S3_BUCKET:?Set dedicated off-site backup bucket}"
: "${ZENTRAX_BACKUP_S3_PREFIX:?Set a dedicated S3 prefix}"
: "${ZENTRAX_BACKUP_AGE_RECIPIENT:?Set age public recipient}"
: "${ZENTRAX_BACKUP_KMS_KEY_ARN:?Set customer-managed KMS key ARN}"
: "${AWS_REGION:?Set AWS_REGION}"
command -v age >/dev/null
command -v aws >/dev/null
command -v jq >/dev/null

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
work="$(mktemp -d)"
cleanup() { rm -rf "$work"; }
trap cleanup EXIT
dump="$work/zentrax-$stamp.dump"
bash "$(dirname "$0")/postgres_backup.sh" "$dump"
manifest="$dump.manifest.json"
sum="$dump.sha256"
dump_digest="$(sha256sum "$dump" | awk '{print $1}')"
manifest_digest="$(sha256sum "$manifest" | awk '{print $1}')"

age -r "$ZENTRAX_BACKUP_AGE_RECIPIENT" -o "$work/backup.dump.age" "$dump"
age -r "$ZENTRAX_BACKUP_AGE_RECIPIENT" -o "$work/backup.manifest.json.age" "$manifest"
prefix="${ZENTRAX_BACKUP_S3_PREFIX%/}/base/${stamp}"
put_immutable() {
  local file="$1" key="$2" digest="$3"
  aws s3api put-object \
    --bucket "$ZENTRAX_BACKUP_S3_BUCKET" \
    --key "$key" \
    --body "$file" \
    --server-side-encryption aws:kms \
    --ssekms-key-id "$ZENTRAX_BACKUP_KMS_KEY_ARN" \
    --if-none-match '*' \
    --metadata "plaintext-sha256=$digest" >/dev/null
  local stored
  stored="$(aws s3api head-object --bucket "$ZENTRAX_BACKUP_S3_BUCKET" --key "$key" --query Metadata.plaintext-sha256 --output text)"
  [[ "$stored" == "$digest" ]] || { echo "S3 object metadata verification failed: $key" >&2; return 1; }
}
put_immutable "$work/backup.dump.age" "$prefix/backup.dump.age" "$dump_digest"
put_immutable "$work/backup.manifest.json.age" "$prefix/backup.manifest.json.age" "$manifest_digest"
echo "Encrypted off-site backup published: s3://$ZENTRAX_BACKUP_S3_BUCKET/$prefix/"
