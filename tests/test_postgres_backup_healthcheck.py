"""Tests for the PostgreSQL backup healthcheck's alert and healthy paths."""

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import subprocess


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "postgres_backup_healthcheck.sh"


def _fake_command(path: Path, name: str, source: str) -> None:
    command = path / name
    command.write_text(source)
    command.chmod(0o755)


def _run_healthcheck(tmp_path, *, latest=None, archiver=None, max_age="26"):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "aws.log"

    _fake_command(
        bin_dir,
        "aws",
        """#!/usr/bin/env python3
import os, pathlib, sys
args = sys.argv[1:]
if args[:2] == ["s3api", "list-objects-v2"]:
    print(os.environ.get("MOCK_LATEST", "None"))
elif args[:2] == ["sns", "publish"]:
    with open(os.environ["MOCK_AWS_LOG"], "a") as f:
        f.write("SNS " + " ".join(args) + "\\n")
else:
    raise SystemExit("unexpected aws invocation: " + repr(args))
""",
    )
    _fake_command(
        bin_dir,
        "psql",
        """#!/usr/bin/env python3
import os
print(os.environ["MOCK_ARCHIVER"])
""",
    )
    _fake_command(bin_dir, "jq", "#!/bin/sh\nexit 0\n")

    env = os.environ.copy()
    env.update(
        {
            "PATH": f"{bin_dir}:{env['PATH']}",
            "ZENTRAX_BACKUP_S3_BUCKET": "test-backups",
            "ZENTRAX_BACKUP_S3_PREFIX": "postgres/prod",
            "ZENTRAX_BACKUP_MAX_AGE_HOURS": max_age,
            "ZENTRAX_BACKUP_ALERT_SNS_TOPIC_ARN": "arn:aws:sns:us-east-1:123456789012:alerts",
            "ZENTRAX_POSTGRES_DSN": "postgresql://monitor@localhost/db",
            "AWS_REGION": "us-east-1",
            "MOCK_LATEST": latest or "None",
            "MOCK_ARCHIVER": archiver or "0000000000000000|0||0|0",
            "MOCK_AWS_LOG": str(log),
        }
    )
    result = subprocess.run(
        ["bash", str(SCRIPT)],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    return result, log


def _iso_hours_ago(hours: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def test_healthcheck_passes_with_recent_backup_and_no_newer_archiver_failure(tmp_path):
    result, log = _run_healthcheck(
        tmp_path,
        latest=_iso_hours_ago(2),
        archiver="000000010000000000000001|1790000000|000000000000000000000000||0",
    )

    assert result.returncode == 0, result.stderr
    assert "Backup health OK" in result.stdout
    assert not log.exists()


def test_healthcheck_alerts_when_backup_is_stale(tmp_path):
    result, log = _run_healthcheck(
        tmp_path,
        latest=_iso_hours_ago(28),
    )

    assert result.returncode == 1
    assert "28 hours old" in result.stderr
    assert "SNS sns publish" in log.read_text()


def test_healthcheck_alerts_when_wal_failure_is_newer_than_last_success(tmp_path):
    result, log = _run_healthcheck(
        tmp_path,
        latest=_iso_hours_ago(1),
        archiver="000000010000000000000001|1790000000|000000010000000000000002|1790000100|1",
    )

    assert result.returncode == 1
    assert "WAL archiver reports a failure newer" in result.stderr
    assert "SNS sns publish" in log.read_text()


def test_healthcheck_alerts_when_bucket_has_no_backup(tmp_path):
    result, log = _run_healthcheck(tmp_path, latest="None")

    assert result.returncode == 1
    assert "No encrypted base backup object found" in result.stderr
    assert "SNS sns publish" in log.read_text()


def test_healthcheck_rejects_non_integer_backup_age_threshold(tmp_path):
    result, _ = _run_healthcheck(
        tmp_path,
        latest=_iso_hours_ago(1),
        max_age="26h",
    )

    assert result.returncode == 2
    assert "must be a positive integer" in result.stderr
