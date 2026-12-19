#!/usr/bin/env bash
# Isolated PostgreSQL physical-backup + point-in-time recovery integration drill.
# Creates two temporary clusters and never touches a configured/customer database.
set -Eeuo pipefail
umask 077

for bin in initdb pg_ctl pg_basebackup pg_verifybackup psql createdb; do
  command -v "$bin" >/dev/null || { echo "Required PostgreSQL tool missing: $bin" >&2; exit 2; }
done

work="$(mktemp -d "${TMPDIR:-/tmp}/zentrax-pitr.XXXXXX")"
primary="$work/primary"
backup="$work/basebackup"
restored="$work/restored"
archive="$work/wal-archive"
mkdir -p "$archive"
primary_started=0
restored_started=0
cleanup() {
  if (( restored_started )); then pg_ctl -D "$restored" -m immediate -w stop >/dev/null 2>&1 || true; fi
  if (( primary_started )); then pg_ctl -D "$primary" -m fast -w stop >/dev/null 2>&1 || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

initdb -D "$primary" --username=postgres --auth-local=trust --auth-host=trust >/dev/null
cat >> "$primary/postgresql.conf" <<EOF
listen_addresses = '127.0.0.1'
port = 55432
wal_level = replica
max_wal_senders = 5
archive_mode = on
archive_timeout = 1
archive_command = 'test ! -f $archive/%f && cp %p $archive/%f'
EOF
pg_ctl -D "$primary" -l "$work/primary.log" -w start >/dev/null
primary_started=1
export PGHOST=127.0.0.1 PGPORT=55432 PGUSER=postgres
psql -X -v ON_ERROR_STOP=1 -d postgres -c "CREATE TABLE pitr_probe (marker text PRIMARY KEY)" >/dev/null
psql -X -v ON_ERROR_STOP=1 -d postgres -c "INSERT INTO pitr_probe VALUES ('baseline')" >/dev/null

# Capture a physical base backup with its own streamed consistency WAL.
pg_basebackup -h 127.0.0.1 -p 55432 -U postgres -D "$backup" -Fp -X stream --checkpoint=fast --no-password --progress
pg_verifybackup "$backup"

wait_for_new_archive() {
  local previous="$1" current attempt
  for attempt in $(seq 1 60); do
    current="$(psql -X -d postgres -Atc "SELECT COALESCE(last_archived_time::text,'') FROM pg_stat_archiver")"
    if [[ -n "$current" && "$current" != "$previous" ]]; then return 0; fi
    sleep 1
  done
  echo "Timed out waiting for PostgreSQL WAL archive progress." >&2
  return 1
}

# This committed row is inside the requested recovery window.
previous="$(psql -X -d postgres -Atc "SELECT COALESCE(last_archived_time::text,'') FROM pg_stat_archiver")"
psql -X -v ON_ERROR_STOP=1 -d postgres -c "INSERT INTO pitr_probe VALUES ('before_target')" >/dev/null
target_time="$(psql -X -d postgres -Atc "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US') || '+00'")"
psql -X -d postgres -Atc "SELECT pg_switch_wal()" >/dev/null
wait_for_new_archive "$previous"

# This committed row must not appear after recovery to target_time.
previous="$(psql -X -d postgres -Atc "SELECT COALESCE(last_archived_time::text,'') FROM pg_stat_archiver")"
psql -X -v ON_ERROR_STOP=1 -d postgres -c "INSERT INTO pitr_probe VALUES ('after_target')" >/dev/null
psql -X -d postgres -Atc "SELECT pg_switch_wal()" >/dev/null
wait_for_new_archive "$previous"
pg_ctl -D "$primary" -m fast -w stop >/dev/null
primary_started=0

# Restore into a separate data directory and replay archived WAL only to target_time.
cp -a "$backup" "$restored"
cat >> "$restored/postgresql.conf" <<EOF
listen_addresses = '127.0.0.1'
port = 55433
archive_mode = off
restore_command = 'cp $archive/%f %p'
recovery_target_time = '$target_time'
recovery_target_action = 'pause'
EOF
touch "$restored/recovery.signal"
pg_ctl -D "$restored" -l "$work/restored.log" -o "-h 127.0.0.1 -p 55433" -w start >/dev/null
restored_started=1
export PGPORT=55433

# Wait until recovery has reached the requested target and paused.
ready=0
for attempt in $(seq 1 60); do
  if psql -X -d postgres -Atc "SELECT 1" >/dev/null 2>&1; then
    in_recovery="$(psql -X -d postgres -Atc "SELECT pg_is_in_recovery()" 2>/dev/null || true)"
    if [[ "$in_recovery" == "t" ]]; then ready=1; break; fi
  fi
  sleep 1
done
if (( ! ready )); then
  cat "$work/restored.log" >&2 || true
  echo "Restored PostgreSQL did not reach paused recovery." >&2
  exit 1
fi

before_count="$(psql -X -d postgres -Atc "SELECT count(*) FROM pitr_probe WHERE marker='before_target'")"
after_count="$(psql -X -d postgres -Atc "SELECT count(*) FROM pitr_probe WHERE marker='after_target'")"
[[ "$before_count" == "1" ]] || { echo "PITR target is missing the pre-target committed row." >&2; exit 1; }
[[ "$after_count" == "0" ]] || { echo "PITR target incorrectly contains a post-target committed row." >&2; exit 1; }
echo "PITR drill passed: physical base backup verified; WAL replay paused at $target_time; pre-target row present; post-target row absent."
