#!/usr/bin/env bash
# Cross-container PostgreSQL DR: encrypted base backup + WAL -> independent recovery container.
set -Eeuo pipefail
umask 077
for bin in docker age age-keygen pg_basebackup pg_verifybackup psql pg_isready tar; do
  command -v "$bin" >/dev/null || { echo "Required tool missing: $bin" >&2; exit 2; }
done
docker info >/dev/null
work="$(mktemp -d /tmp/zentrax-cross-server-dr.XXXXXX)"
offsite="$work/offsite"
mkdir -p "$offsite/base" "$offsite/wal"
chmod 0777 "$offsite" "$offsite/wal"
image="zentrax-dr-postgres:ci"
source_name="zentrax-dr-primary-$$"
recovery_name="zentrax-dr-recovery-$$"
source_port=55440
recovery_port=55441
password="zentrax-ci-only-password"
source_started=0
recovery_started=0
cleanup() {
  if (( recovery_started )); then docker rm -f "$recovery_name" >/dev/null 2>&1 || true; fi
  if (( source_started )); then docker rm -f "$source_name" >/dev/null 2>&1 || true; fi
  rm -rf "$work"
}
trap cleanup EXIT

docker build -t "$image" -f tests/disaster_recovery/Dockerfile tests/disaster_recovery
age-keygen -o "$work/age-identity"
chmod 0600 "$work/age-identity"
recipient="$(age-keygen -y "$work/age-identity")"
[[ "$recipient" == age1* ]] || { echo "Could not derive age recipient." >&2; exit 1; }

docker run -d --name "$source_name" \
  -e POSTGRES_PASSWORD="$password" \
  -v "$offsite:/offsite" \
  -p "127.0.0.1:$source_port:5432" \
  "$image" postgres \
  -c wal_level=replica -c max_wal_senders=5 -c archive_mode=on \
  -c archive_timeout=1s \
  -c "archive_command=age -r $recipient -o /offsite/wal/%f.age %p" >/dev/null
source_started=1
export PGPASSWORD="$password"
for attempt in $(seq 1 90); do
  pg_isready -h 127.0.0.1 -p "$source_port" -U postgres >/dev/null 2>&1 && break
  sleep 1
done
pg_isready -h 127.0.0.1 -p "$source_port" -U postgres >/dev/null
# Add a replication-only rule for Docker's bridge network; the stock image
# intentionally has no pg_hba.conf entry for physical replication connections.
docker exec "$source_name" bash -lc \
  "printf '%s\\n' 'host replication postgres 172.16.0.0/12 scram-sha-256' >> \"\$PGDATA/pg_hba.conf\"; kill -HUP 1"
source_dsn="host=127.0.0.1 port=$source_port user=postgres dbname=postgres"
psql "$source_dsn" -X -v ON_ERROR_STOP=1 -c "CREATE TABLE dr_probe (marker text PRIMARY KEY)" >/dev/null
psql "$source_dsn" -X -v ON_ERROR_STOP=1 -c "INSERT INTO dr_probe VALUES ('baseline')" >/dev/null

pg_basebackup --dbname="$source_dsn" --pgdata="$work/base/base" \
  --format=plain --wal-method=stream --checkpoint=fast --no-password
pg_verifybackup "$work/base/base"
tar -C "$work/base" -czf "$work/physical-base.tar.gz" base
age -r "$recipient" -o "$offsite/base/physical-base.tar.gz.age" "$work/physical-base.tar.gz"
test -s "$offsite/base/physical-base.tar.gz.age"

last_archived() {
  psql "$source_dsn" -X -v ON_ERROR_STOP=1 -Atc \
    "SELECT COALESCE(last_archived_wal, '') FROM pg_stat_archiver"
}
switch_and_wait() {
  local previous="$1" current attempt
  psql "$source_dsn" -X -v ON_ERROR_STOP=1 -Atc "SELECT pg_switch_wal()" >/dev/null
  for attempt in $(seq 1 90); do
    current="$(last_archived)"
    [[ -n "$current" && "$current" != "$previous" ]] && return 0
    sleep 1
  done
  echo "Timed out waiting for WAL archiving." >&2
  docker logs "$source_name" >&2 || true
  return 1
}

previous="$(last_archived)"
psql "$source_dsn" -X -v ON_ERROR_STOP=1 -c "INSERT INTO dr_probe VALUES ('before_target')" >/dev/null
target_time="$(psql "$source_dsn" -X -v ON_ERROR_STOP=1 -Atc \
  "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US') || '+00'")"
switch_and_wait "$previous"
previous="$(last_archived)"
psql "$source_dsn" -X -v ON_ERROR_STOP=1 -c "INSERT INTO dr_probe VALUES ('after_target')" >/dev/null
switch_and_wait "$previous"

wal_count="$(find "$offsite/wal" -maxdepth 1 -type f -name '*.age' | wc -l | tr -d ' ')"
[[ "$wal_count" -ge 2 ]] || { echo "Expected at least two encrypted WAL segments; found $wal_count." >&2; exit 1; }
if find "$offsite/wal" -maxdepth 1 -type f ! -name '*.age' | grep -q .; then
  echo "Plaintext WAL found in offsite archive." >&2
  exit 1
fi

# Simulate primary-host loss before any recovery operation.
docker rm -f "$source_name" >/dev/null
source_started=0

docker run -d --name "$recovery_name" --user root --entrypoint bash \
  -v "$offsite:/offsite:ro" \
  -p "127.0.0.1:$recovery_port:5541" \
  "$image" -lc "sleep infinity" >/dev/null
recovery_started=1
docker cp "$work/age-identity" "$recovery_name:/tmp/recovery-age-identity"
docker exec "$recovery_name" chown postgres:postgres /tmp/recovery-age-identity
docker exec "$recovery_name" chmod 0600 /tmp/recovery-age-identity
docker exec "$recovery_name" age -d -i /tmp/recovery-age-identity \
  -o /tmp/physical-base.tar.gz /offsite/base/physical-base.tar.gz.age
docker exec "$recovery_name" mkdir -p /recovery
docker exec "$recovery_name" tar -xzf /tmp/physical-base.tar.gz -C /recovery
docker exec "$recovery_name" pg_verifybackup /recovery/base
docker exec "$recovery_name" mv /recovery/base /recovery/pgdata
docker exec "$recovery_name" chown -R postgres:postgres /recovery/pgdata

docker exec "$recovery_name" bash -lc "cat >> /recovery/pgdata/postgresql.conf <<'PGCONF'
listen_addresses = '*'
port = 5541
archive_mode = off
restore_command = 'age -d -i /tmp/recovery-age-identity -o %p /offsite/wal/%f.age'
recovery_target_time = '$target_time'
recovery_target_action = 'pause'
PGCONF
touch /recovery/pgdata/recovery.signal
chown postgres:postgres /recovery/pgdata/recovery.signal
"
docker exec "$recovery_name" su postgres -s /bin/bash -c \
  "pg_ctl -D /recovery/pgdata -l /tmp/recovery.log -o '-h 0.0.0.0 -p 5541' -w start" >/dev/null

recovery_dsn="host=127.0.0.1 port=$recovery_port user=postgres dbname=postgres"
ready=0
for attempt in $(seq 1 120); do
  if pg_isready -h 127.0.0.1 -p "$recovery_port" -U postgres >/dev/null 2>&1; then
    paused="$(psql "$recovery_dsn" -X -v ON_ERROR_STOP=1 -Atc \
      "SELECT pg_is_wal_replay_paused()" 2>/dev/null || true)"
    if [[ "$paused" == "t" ]]; then ready=1; break; fi
  fi
  sleep 1
done
if (( ! ready )); then
  docker exec "$recovery_name" cat /tmp/recovery.log >&2 || true
  echo "Recovery server did not reach the paused PITR target." >&2
  exit 1
fi
before_count="$(psql "$recovery_dsn" -X -v ON_ERROR_STOP=1 -Atc "SELECT count(*) FROM dr_probe WHERE marker='before_target'")"
after_count="$(psql "$recovery_dsn" -X -v ON_ERROR_STOP=1 -Atc "SELECT count(*) FROM dr_probe WHERE marker='after_target'")"
[[ "$before_count" == "1" ]] || { echo "Pre-target transaction missing." >&2; exit 1; }
[[ "$after_count" == "0" ]] || { echo "Post-target transaction survived PITR." >&2; exit 1; }
echo "CROSS-SERVER DR DRILL PASSED"
echo "Primary container destroyed; separate recovery container restored encrypted physical backup."
echo "Encrypted WAL replayed to $target_time; pre-target row present; post-target row absent."
echo "Encrypted WAL segments verified: $wal_count"
