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
for bin in aws age tar sha256sum pg_verifybackup python3; do command -v "$bin" >/dev/null; done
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

# Validate member types and canonical paths before extraction. In particular,
# reject symlinks and hardlinks so a crafted archive cannot redirect writes
# outside the private staging directory.
python3 - "$tmp/backup.tar.gz" <<'PY'
import pathlib
import sys
import tarfile

archive_path = sys.argv[1]
seen = set()
has_manifest = False
has_metadata = False
try:
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            name = member.name
            if not name or "\\" in name:
                raise ValueError(f"invalid archive path: {name!r}")
            path = pathlib.PurePosixPath(name)
            normalized = str(path)
            if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
                raise ValueError(f"unsafe archive path: {name!r}")
            if normalized in seen:
                raise ValueError(f"duplicate archive path: {name!r}")
            seen.add(normalized)
            allowed = normalized == "base" or normalized.startswith("base/") or normalized == "metadata.json"
            if not allowed:
                raise ValueError(f"unexpected archive path: {name!r}")
            if member.issym() or member.islnk() or not (member.isdir() or member.isreg()):
                raise ValueError(f"unsupported archive entry type: {name!r}")
            if normalized == "base/backup_manifest" and member.isreg():
                has_manifest = True
            if normalized == "metadata.json" and member.isreg():
                has_metadata = True
        if not has_manifest:
            raise ValueError("PostgreSQL backup manifest missing from archive.")
        if not has_metadata:
            raise ValueError("physical backup metadata missing from archive.")
except (tarfile.TarError, OSError, ValueError) as exc:
    print(f"Unsafe or invalid physical backup archive: {exc}", file=sys.stderr)
    sys.exit(1)
PY

tar --no-same-owner --no-same-permissions -xzf "$tmp/backup.tar.gz" -C "$tmp"
pg_verifybackup "$tmp/base"
mv "$tmp/base" "$target"
echo "Physical base backup restored and verified in new data directory: $target"
echo "Configure restore_command and recovery.signal, then validate PITR before any application cutover."
