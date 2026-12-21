#!/usr/bin/env bash
# PostgreSQL restore_command helper: fetch an encrypted WAL segment and decrypt it.
set -Eeuo pipefail
umask 077

: "${ZENTRAX_WAL_S3_BUCKET:?Set the dedicated S3 bucket name}"
: "${ZENTRAX_WAL_AGE_IDENTITY_FILE:?Set the protected age identity file path}"
: "${AWS_REGION:?Set AWS_REGION}"
: "${ZENTRAX_WAL_S3_PREFIX:?Set a dedicated S3 prefix}"

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 WAL_SEGMENT_NAME /restore/destination/path" >&2
  exit 2
fi
wal_name="$1"
destination="$2"
[[ "$wal_name" =~ ^[0-9A-F]{24}$ ]] || { echo "Invalid PostgreSQL WAL segment name." >&2; exit 2; }
[[ -f "$ZENTRAX_WAL_AGE_IDENTITY_FILE" ]] || { echo "Age identity file is missing." >&2; exit 2; }
[[ "$ZENTRAX_WAL_S3_PREFIX" != /* && "$ZENTRAX_WAL_S3_PREFIX" != *..* ]] || {
  echo "S3 prefix must be relative and must not contain '..'." >&2; exit 2;
}
command -v age >/dev/null
command -v aws >/dev/null

object_key="${ZENTRAX_WAL_S3_PREFIX%/}/wal/$wal_name.age"
expected="$(aws s3api head-object --bucket "$ZENTRAX_WAL_S3_BUCKET" --key "$object_key" --query Metadata.sha256 --output text)"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]] || { echo "WAL object has no valid SHA-256 metadata." >&2; exit 1; }
destination_dir="$(dirname "$destination")"
mkdir -p "$destination_dir"
tmp_dir="$(mktemp -d "$destination_dir/.zentrax-wal-restore.XXXXXX")"
cleanup() { rm -rf "$tmp_dir"; }
trap cleanup EXIT
aws s3api get-object --bucket "$ZENTRAX_WAL_S3_BUCKET" --key "$object_key" "$tmp_dir/$wal_name.age" >/dev/null
age -d -i "$ZENTRAX_WAL_AGE_IDENTITY_FILE" -o "$tmp_dir/$wal_name" "$tmp_dir/$wal_name.age"
actual="$(sha256sum "$tmp_dir/$wal_name" | awk '{print $1}')"
[[ "$actual" == "$expected" ]] || { echo "Decrypted WAL checksum mismatch." >&2; exit 1; }
mv -f "$tmp_dir/$wal_name" "$destination"
