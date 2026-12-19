#!/usr/bin/env bash
# Restore a verified custom-format backup into a new, empty PostgreSQL database.
set -Eeuo pipefail

: "${ZENTRAX_RESTORE_DSN:?Set ZENTRAX_RESTORE_DSN to the target PostgreSQL database}"
: "${ZENTRAX_RESTORE_CONFIRM:?Set ZENTRAX_RESTORE_CONFIRM=YES after reviewing the target}"
if [[ "$ZENTRAX_RESTORE_CONFIRM" != "YES" ]]; then
  echo "Restore requires ZENTRAX_RESTORE_CONFIRM=YES." >&2
  exit 2
fi
if [[ $# -ne 1 ]]; then
  echo "Usage: $0 /secure/path/zentrax.dump" >&2
  exit 2
fi
backup_path="$1"
for file in "$backup_path" "$backup_path.sha256" "$backup_path.manifest.json"; do
  [[ -f "$file" ]] || { echo "Required backup file missing: $file" >&2; exit 2; }
done

expected="$(awk 'NR==1 {print $1}' "$backup_path.sha256")"
[[ "$expected" =~ ^[0-9a-f]{64}$ ]] || { echo "Invalid SHA-256 sidecar." >&2; exit 2; }
actual="$(sha256sum "$backup_path" | awk '{print $1}')"
[[ "$actual" == "$expected" ]] || { echo "Backup checksum mismatch; refusing restore." >&2; exit 2; }
pg_restore --list "$backup_path" >/dev/null
python - "$backup_path.manifest.json" "$backup_path" "$expected" <<'PY'
import json, pathlib, sys
manifest_path, backup, digest = sys.argv[1:]
data = json.loads(pathlib.Path(manifest_path).read_text())
if data.get("format") != "postgresql-custom":
    raise SystemExit("Unsupported backup format.")
if data.get("backup_file") != pathlib.Path(backup).name or data.get("sha256") != digest:
    raise SystemExit("Backup manifest does not match the archive.")
PY

# Do not permit an in-place restore or overwrite of an existing database schema.
target_db="$(psql "$ZENTRAX_RESTORE_DSN" -X -v ON_ERROR_STOP=1 -Atc 'SELECT current_database()')"
source_db="$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["source_database"])' "$backup_path.manifest.json")"
if [[ "$target_db" == "$source_db" ]]; then
  echo "Target database matches the source database; restore must use a separate database." >&2
  exit 2
fi
target_server_version_num="$(psql "$ZENTRAX_RESTORE_DSN" -X -v ON_ERROR_STOP=1 -Atc 'SHOW server_version_num')"
target_major="$((target_server_version_num / 10000))"
restore_version="$(pg_restore --version)"
restore_major="$(printf '%s' "$restore_version" | sed -E 's/.* ([0-9]+)(\..*)?$/\1/')"
source_major="$(python -c 'import json,sys; print(json.load(open(sys.argv[1]))["source_server_major"])' "$backup_path.manifest.json")"
if [[ "$target_major" != "$source_major" || "$restore_major" != "$target_major" ]]; then
  echo "Restore requires matching PostgreSQL major versions (source=$source_major, target=$target_major, pg_restore=$restore_major)." >&2
  exit 2
fi
object_count="$(psql "$ZENTRAX_RESTORE_DSN" -X -v ON_ERROR_STOP=1 -Atc "
  SELECT count(*) FROM pg_class c
  JOIN pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname NOT IN ('pg_catalog','information_schema')
    AND n.nspname NOT LIKE 'pg_toast%'
    AND c.relkind IN ('r','p','v','m','S','f')
")"
if [[ "$object_count" != "0" ]]; then
  echo "Target database is not empty ($object_count user objects); refusing restore." >&2
  exit 2
fi

pg_restore --exit-on-error --no-owner --no-acl --single-transaction \
  --dbname="$ZENTRAX_RESTORE_DSN" "$backup_path"
echo "Restore completed into database: $target_db"
echo "Reapply environment-specific roles/grants and validate tenant RLS before application cutover."
