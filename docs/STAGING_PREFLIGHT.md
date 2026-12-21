# Staging configuration preflight

Run this before starting the enterprise staging stack. The command validates configuration shape only; it does not contact a cloud provider, identity provider, SMTP server, or PostgreSQL instance.

## Prepare configuration

1. Copy `.env.enterprise.example` to an untracked `.env` file in the deployment environment.
2. Set `ZENTRAX_ENV=staging`.
3. Configure a PostgreSQL DSN with TLS enabled (`sslmode=require`, `verify-ca`, or `verify-full`).
4. Set an explicit comma-separated `ZENTRAX_WORKER_TENANT_IDS` allowlist containing only approved tenant UUIDs.
5. Configure `ZENTRAX_CLOUD_IDENTITY_BINDINGS` as a non-empty JSON array. Each entry must bind one tenant UUID, provider (`aws`, `azure`, or `gcp`), and unique `credential_reference`, with the provider-specific role/secret ARN references documented in [Enterprise Runtime Deployment](ENTERPRISE_RUNTIME_DEPLOYMENT.md).
6. Configure HTTPS OIDC issuer and callback, a pre-existing tenant UUID, and Alertmanager SMTP sender/receiver values.
7. Store actual secrets in the deployment secret manager. Do not commit `.env`, paste credentials into chat, or put raw cloud credentials inside identity-binding JSON.

## Validate

From the repository root:

```sh
python scripts/staging_preflight.py --env-file .env
```

A successful result means required configuration fields and formats are present. It does not prove that credentials work, that permissions are least-privilege, or that database, OIDC, SMTP, cloud scans, monitoring delivery, restore, or tenant isolation pass in a live environment.

## Next steps after preflight

- Apply PostgreSQL migrations using the separate migration role.
- Start the private staging Compose stack and confirm API/worker readiness.
- Execute every applicable gate in [Staging Acceptance Runbook](STAGING_ACCEPTANCE_RUNBOOK.md).
- Record blocked gates as blocked. Do not promote to production until signed evidence and independent review are complete.

The script does not print configured values and is not a production deployment command.
