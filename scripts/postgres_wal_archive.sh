#!/usr/bin/env bash
# PostgreSQL archive_command helper: age-encrypt one WAL segment and upload it to S3.
set -Eeuo pipefail
umask 077

: "${ZENTRAX_WAL_S3_BUCKET:?Set the dedicated S3 bucket name}"
: "${ZENTRAX_WAL_AGE_RECIPIENT:?Set the age public recipient}"
: "${ZENTRAX_WAL_KMS_KEY_ARN:?Set the customer-approved KMS key ARN}"
: "${AWS_REGION:?Set AWS_REGION}"
: "${ZENTRAX_WAL_S3_PREFIX:?Set a dedicated S3 prefix}"

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 /path/to/archived-wal WAL_SEGMENT_NAME" >&2
  exit 2
fi
source_path="$1"
wal_name="$2"
[[ -f "$source_path" ]] || { echo "WAL source file does not exist." >&2; exit 2; }
[[ "$wal_name" =~ ^[0-9A-F]{24}$ ]] || { echo "Invalid PostgreSQL WAL segment name." >&2; exit 2; }
[[ "$ZENTRAX_WAL_S3_PREFIX" != /* && "$ZENTRAX_WAL_S3_PREFIX" != *..* ]] || {
  echo "S3 prefix must be relative and must not contain '..'." >&2; exit 2;
}
command -v age >/dev/null
command -v aws >/dev/null

object_key="${ZENTRAX_WAL_S3_PREFIX%/}/wal/$wal_name.age"
digest="$(sha256sum "$source_path" | awk '{print $1}')"
# archive_command can be retried after a network timeout. Accept an existing
# object only when its recorded plaintext digest matches this exact WAL segment.
if metadata="$(aws s3api head-object --bucket "$ZENTRAX_WAL_S3_BUCKET" --key "$object_key" --query Metadata.sha256 --output text 2>/dev/null)"; then
  if [[ "$metadata" == "$digest" ]]; then
    exit 0
  fi
  echo "A different WAL object already exists at the immutable segment key." >&2
  exit 1
fi

tmp_dir="$(mktemp -d)"
cleanup() { rm -rf "$tmp_dir"; }
trap cleanup EXIT
age -r "$ZENTRAX_WAL_AGE_RECIPIENT" -o "$tmp_dir/$wal_name.age" "$source_path"
aws s3api put-object \
  --bucket "$ZENTRAX_WAL_S3_BUCKET" \
  --key "$object_key" \
  --body "$tmp_dir/$wal_name.age" \
  --server-side-encryption aws:kms \
  --ssekms-key-id "$ZENTRAX_WAL_KMS_KEY_ARN" \
  --if-none-match '*' \
  --metadata "sha256=$digest" >/dev/null
# Read-after-write verification catches incomplete/misconfigured uploads.
uploaded="$(aws s3api head-object --bucket "$ZENTRAX_WAL_S3_BUCKET" --key "$object_key" --query Metadata.sha256 --output text)"
[[ "$uploaded" == "$digest" ]] || { echo "Uploaded WAL metadata verification failed." >&2; exit 1; }
