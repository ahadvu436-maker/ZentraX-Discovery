#!/usr/bin/env bash
# Create and verify a portable custom-format PostgreSQL backup.
set -Eeuo pipefail
umask 077

: "${ZENTRAX_POSTGRES_DSN:?Set ZENTRAX_POSTGRES_DSN to the source PostgreSQL connection string}"
if [[ $# -ne 1 ]]; then
  echo "Usage: $0 /secure/path/zentrax.dump" >&2
  exit 2
fi
backup_path="$1"
if [[ -e "$backup_path" || -e "$backup_path.sha256" || -e "$backup_path.manifest.json" ]]; then
  echo "Refusing to overwrite an existing backup or sidecar." >&2
  exit 2
fi
backup_dir="$(dirname "$backup_path")"
mkdir -p "$backup_dir"
tmp_dump="$(mktemp "$backup_dir/.zentrax-backup.XXXXXX")"
tmp_sum="$tmp_dump.sha256"
tmp_manifest="$tmp_dump.manifest.json"
cleanup() { rm -f "$tmp_dump" "$tmp_sum" "$tmp_manifest"; }
trap cleanup EXIT

pg_dump --format=custom --no-owner --no-acl --compress=6 \
  --file="$tmp_dump" "$ZENTRAX_POSTGRES_DSN"
# A successful pg_dump exit alone is not enough: parse the archive before publishing it.
pg_restore --list "$tmp_dump" >/dev/null
digest="$(sha256sum "$tmp_dump" | awk '{print $1}')"
printf '%s  %s\n' "$digest" "$(basename "$backup_path")" > "$tmp_sum"
created_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
pg_dump_version="$(pg_dump --version)"
pg_dump_major="$(printf '%s' "$pg_dump_version" | sed -E 's/.* ([0-9]+)(\..*)?$/\1/')"
server_version_num="$(psql "$ZENTRAX_POSTGRES_DSN" -X -v ON_ERROR_STOP=1 -Atc 'SHOW server_version_num')"
server_major="$((server_version_num / 10000))"
if [[ "$pg_dump_major" != "$server_major" ]]; then
  echo "pg_dump major version ($pg_dump_major) must match PostgreSQL server major version ($server_major)." >&2
  exit 2
fi
database_name="$(psql "$ZENTRAX_POSTGRES_DSN" -X -v ON_ERROR_STOP=1 -Atc 'SELECT current_database()')"
python - "$tmp_manifest" "$created_at" "$pg_dump_version" "$database_name" "$server_major" "$tmp_sum" "$backup_path" <<'PY'
import json, pathlib, sys
manifest, created, version, database, server_major, checksum_file, backup = sys.argv[1:]
digest = pathlib.Path(checksum_file).read_text().split()[0]
pathlib.Path(manifest).write_text(json.dumps({
    "format": "postgresql-custom",
    "created_at": created,
    "pg_dump_version": version,
    "source_server_major": int(server_major),
    "source_database": database,
    "backup_file": pathlib.Path(backup).name,
    "sha256": digest,
}, sort_keys=True, indent=2) + "\n")
PY
mv "$tmp_dump" "$backup_path"
mv "$tmp_sum" "$backup_path.sha256"
mv "$tmp_manifest" "$backup_path.manifest.json"
trap - EXIT
echo "Backup created and archive-verified: $backup_path"
echo "SHA-256: $(cut -d ' ' -f1 "$backup_path.sha256")"
