#!/usr/bin/env bash
# Download, decrypt, verify, and place an encrypted physical base backup in a NEW data directory.
set -Eeuo pipefail
umask 077
: "${ZENTRAX_PHYSICAL_S3_BUCKET:?Set physical-backup bucket}"
: "${ZENTRAX_PHYSICAL_AGE_IDENTITY_FILE:?Set protected age identity path}"
: "${AWS_REGION:?Set AWS_REGION}"
if [[ $# -ne 2 ]]; then echo "Usage: $0 S3_OBJECT_KEY /new/empty/PGDATA" >&2; exit 2; fi
key="$1"
target="$2"
[[ "$key" != /* && "$key" != *..* ]] || { echo "Unsafe S3 object key." >&2; exit 2; }
[[ -f "$ZENTRAX_PHYSICAL_AGE_IDENTITY_FILE" ]] || { echo "Age identity file missing." >&2; exit 2; }
[[ ! -e "$target" ]] || { echo "Target path must not already exist; refusing overwrite." >&2; exit 2; }
for bin in aws age tar sha256sum pg_verifybackup; do command -v "$bin" >/dev/null; done
parent="$(dirname "$target")"
mkdir -p "$parent"
tmp="$(mktemp -d "$parent/.zentrax-physical-restore.XXXXXX")"
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT
expected="$(aws s3api head-object --bucket "$ZENTRAX_PHYSICAL_S3_BUCKET" --key "$key" --query Metadata.sha256 --output text)"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]] || { echo "S3 object has no valid SHA-256 metadata." >&2; exit 1; }
aws s3api get-object --bucket "$ZENTRAX_PHYSICAL_S3_BUCKET" --key "$key" "$tmp/backup.tar.gz.age" >/dev/null
age -d -i "$ZENTRAX_PHYSICAL_AGE_IDENTITY_FILE" -o "$tmp/backup.tar.gz" "$tmp/backup.tar.gz.age"
actual="$(sha256sum "$tmp/backup.tar.gz" | awk '{print $1}')"
[[ "$actual" == "$expected" ]] || { echo "Physical backup checksum mismatch." >&2; exit 1; }
while IFS= read -r entry; do
  case "$entry" in
    base|base/*|metadata.json) ;;
    *) echo "Unexpected archive path: $entry" >&2; exit 1 ;;
  esac
  [[ "$entry" != *"/../"* && "$entry" != "base/.." ]] || { echo "Unsafe archive path." >&2; exit 1; }
done < <(tar -tzf "$tmp/backup.tar.gz")
tar -xzf "$tmp/backup.tar.gz" -C "$tmp"
[[ -f "$tmp/base/backup_manifest" ]] || { echo "PostgreSQL backup manifest missing." >&2; exit 1; }
pg_verifybackup "$tmp/base"
mv "$tmp/base" "$target"
echo "Physical base backup restored and verified in new data directory: $target"
echo "Configure restore_command and recovery.signal, then validate PITR before any application cutover."
