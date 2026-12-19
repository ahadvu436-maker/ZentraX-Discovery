from __future__ import annotations

import hashlib
import os
import subprocess
import tarfile
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "postgres_physical_restore.sh"


def archive_file(
    path: Path,
    traversal: bool = False,
    symlink: bool = False,
    hardlink: bool = False,
    missing_manifest: bool = False,
) -> str:
    import io

    with tarfile.open(path, "w:gz") as archive:
        if traversal:
            data = b"blocked"
            info = tarfile.TarInfo("../zentrax-escape.txt")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        elif symlink:
            info = tarfile.TarInfo("base/redirect")
            info.type = tarfile.SYMTYPE
            info.linkname = "../../outside"
            archive.addfile(info)
            info = tarfile.TarInfo("base/backup_manifest")
            data = b'{"version":1}\\n'
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
            info = tarfile.TarInfo("metadata.json")
            data = b'{"format":"postgresql-physical-basebackup"}\\n'
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        elif hardlink:
            info = tarfile.TarInfo("base/redirect")
            info.type = tarfile.LNKTYPE
            info.linkname = "base/backup_manifest"
            archive.addfile(info)
            for name, data in (
                ("base/backup_manifest", b'{"version":1}\\n'),
                ("metadata.json", b'{"format":"postgresql-physical-basebackup"}\\n'),
            ):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        else:
            entries = [("metadata.json", b'{"format":"postgresql-physical-basebackup"}\\n')]
            if not missing_manifest:
                entries.insert(0, ("base/backup_manifest", b'{"version":1}\\n'))
            for name, data in entries:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_restore(tmp_path: Path, archive: Path, digest: str, target: Path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    tools = {
        "aws": """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1 $2" == "s3api head-object" ]]; then
  printf '%s\\n' "$MOCK_SHA256"
elif [[ "$1 $2" == "s3api get-object" ]]; then
  for destination in "$@"; do :; done
  cp "$MOCK_ARCHIVE" "$destination"
else
  exit 90
fi
""",
        "age": """#!/usr/bin/env bash
set -euo pipefail
out=""
input=""
while (($#)); do
  case "$1" in
    -d) shift ;;
    -i) shift 2 ;;
    -o) out="$2"; shift 2 ;;
    *) input="$1"; shift ;;
  esac
done
cp "$input" "$out"
""",
        "pg_verifybackup": """#!/usr/bin/env bash
set -euo pipefail
test -f "$1/backup_manifest"
""",
    }
    for name, content in tools.items():
        executable = bindir / name
        executable.write_text(content, encoding="utf-8")
        executable.chmod(0o755)
    identity = tmp_path / "age-identity"
    identity.write_text("test-only identity\\n", encoding="utf-8")
    env = os.environ.copy()
    env.update({
        "PATH": f"{bindir}{os.pathsep}{env.get('PATH', '')}",
        "AWS_REGION": "us-east-1",
        "ZENTRAX_PHYSICAL_S3_BUCKET": "unit-test-bucket",
        "ZENTRAX_PHYSICAL_AGE_IDENTITY_FILE": str(identity),
        "MOCK_ARCHIVE": str(archive),
        "MOCK_SHA256": digest,
    })
    return subprocess.run(
        ["/bin/bash", str(SCRIPT), "physical/base/test.tar.gz.age", str(target)],
        cwd=REPO, env=env, text=True, capture_output=True, check=False,
    )


def test_verified_backup_restores_into_new_target(tmp_path: Path):
    archive = tmp_path / "backup.tar.gz"
    digest = archive_file(archive)
    target = tmp_path / "restore" / "pgdata"
    result = run_restore(tmp_path, archive, digest, target)
    assert result.returncode == 0, result.stderr
    assert (target / "backup_manifest").is_file()
    assert "restored and verified" in result.stdout


def test_existing_target_is_never_overwritten(tmp_path: Path):
    archive = tmp_path / "backup.tar.gz"
    digest = archive_file(archive)
    target = tmp_path / "restore" / "pgdata"
    target.mkdir(parents=True)
    marker = target / "keep.txt"
    marker.write_text("keep me", encoding="utf-8")
    result = run_restore(tmp_path, archive, digest, target)
    assert result.returncode != 0
    assert "must not already exist" in result.stderr
    assert marker.read_text(encoding="utf-8") == "keep me"


def test_checksum_mismatch_is_rejected(tmp_path: Path):
    archive = tmp_path / "backup.tar.gz"
    archive_file(archive)
    target = tmp_path / "restore" / "pgdata"
    result = run_restore(tmp_path, archive, "0" * 64, target)
    assert result.returncode != 0
    assert "checksum mismatch" in result.stderr
    assert not target.exists()


def test_archive_path_traversal_is_rejected(tmp_path: Path):
    archive = tmp_path / "backup.tar.gz"
    digest = archive_file(archive, traversal=True)
    target = tmp_path / "restore" / "pgdata"
    result = run_restore(tmp_path, archive, digest, target)
    assert result.returncode != 0
    assert "unexpected archive path" in result.stderr.lower()
    assert not target.exists()
    assert not (tmp_path / "zentrax-escape.txt").exists()


def test_archive_symlink_is_rejected_before_extraction(tmp_path: Path):
    archive = tmp_path / "backup.tar.gz"
    digest = archive_file(archive, symlink=True)
    target = tmp_path / "restore" / "pgdata"
    result = run_restore(tmp_path, archive, digest, target)
    assert result.returncode != 0
    assert "unsupported archive entry type" in result.stderr
    assert not target.exists()
    assert not (tmp_path / "outside").exists()


def test_archive_hardlink_is_rejected_before_extraction(tmp_path: Path):
    archive = tmp_path / "backup.tar.gz"
    digest = archive_file(archive, hardlink=True)
    target = tmp_path / "restore" / "pgdata"
    result = run_restore(tmp_path, archive, digest, target)
    assert result.returncode != 0
    assert "unsupported archive entry type" in result.stderr
    assert not target.exists()


def test_archive_without_manifest_is_rejected(tmp_path: Path):
    archive = tmp_path / "backup.tar.gz"
    digest = archive_file(archive, missing_manifest=True)
    target = tmp_path / "restore" / "pgdata"
    result = run_restore(tmp_path, archive, digest, target)
    assert result.returncode != 0
    assert "backup manifest missing" in result.stderr.lower()
    assert not target.exists()
