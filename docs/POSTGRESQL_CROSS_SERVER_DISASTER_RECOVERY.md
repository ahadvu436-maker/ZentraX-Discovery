# Cross-server PostgreSQL disaster-recovery drill

## CI procedure

The workflow creates two independent PostgreSQL 16 Docker containers.

1. The primary container creates a physical base backup. Subsequent WAL segments are encrypted with a real age recipient and written to an offsite staging directory.
2. The base backup archive is also encrypted with age. The staging directory contains encrypted backup and WAL artifacts only.
3. The primary container is stopped and removed before recovery begins.
4. A separate recovery container receives read-only access to the offsite artifacts, decrypts the base backup, validates its PostgreSQL backup manifest, and restores WAL through an age-based restore_command.
5. PostgreSQL pauses at a timestamp recovery target. The drill passes only if the committed pre-target marker exists and the post-target marker does not.

The test uses actual PostgreSQL 16 physical backup/verification tools and actual age encryption/decryption. The source and recovery database instances have separate containers and separate PGDATA directories.

## Run locally

Requirements: Docker Engine, PostgreSQL 16 client tools, age, and age-keygen.

\`\`\`bash
bash scripts/postgres_cross_server_dr_drill.sh
\`\`\`

The script builds its own test image and removes the temporary containers and working directory on exit. It uses local ports 55440 and 55441.

## Evidence and limitations

A passing CI run proves cross-container restore of an encrypted physical backup and encrypted WAL, source-container destruction before recovery, and timestamp-based PITR verification.

It is still a controlled simulation on one GitHub Actions runner. The offsite staging directory is a mounted CI workspace, not a separate physical host, region, AWS account, or S3 bucket. It does not validate KMS, IAM, key custody, real network isolation, production secrets, application cutover, measured customer RPO/RTO, or a live failover. Production acceptance must repeat the drill across separately administered hosts/accounts and record measured RPO/RTO before customer rollout.
