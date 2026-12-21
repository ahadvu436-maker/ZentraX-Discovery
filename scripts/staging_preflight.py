#!/usr/bin/env python3
"""Validate required staging configuration without printing secret values."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlparse
from uuid import UUID


REQUIRED_SMTP = (
    "ZENTRAX_SMTP_HOST",
    "ZENTRAX_ALERT_FROM",
    "ZENTRAX_SMTP_USERNAME",
    "ZENTRAX_SMTP_PASSWORD",
    "ZENTRAX_ALERT_TO",
)


def load_env_file(path: Path, environ: dict[str, str]) -> None:
    """Load simple KEY=value entries; process environment always takes precedence."""
    if not path.exists():
        raise ValueError(f"Environment file not found: {path}")
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if value.startswith(("'", '"')) and value.endswith(value[0]) and len(value) >= 2:
            value = value[1:-1]
        if key and key not in environ:
            environ[key] = value


def _https_url(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme == "https" and bool(parsed.netloc) and not parsed.username and not parsed.password


def validate_staging_config(env: dict[str, str]) -> list[str]:
    """Return actionable errors. Never include configured values in diagnostics."""
    errors: list[str] = []

    if env.get("ZENTRAX_ENV", "").lower() != "staging":
        errors.append("ZENTRAX_ENV must be explicitly set to 'staging'.")

    dsn = env.get("ZENTRAX_POSTGRES_DSN", "").strip()
    if not dsn.startswith(("postgresql://", "postgres://")):
        errors.append("ZENTRAX_POSTGRES_DSN must point to PostgreSQL.")
    elif "sslmode=" not in dsn or not re.search(r"(?:[?&])sslmode=(?:require|verify-ca|verify-full)(?:&|$)", dsn):
        errors.append("ZENTRAX_POSTGRES_DSN must require TLS with sslmode=require, verify-ca, or verify-full.")

    raw_tenants = env.get("ZENTRAX_WORKER_TENANT_IDS") or env.get("ZENTRAX_WORKER_TENANT_ID", "")
    tenant_ids = [item.strip() for item in raw_tenants.split(",") if item.strip()]
    if not tenant_ids:
        errors.append("Configure an explicit worker tenant UUID allowlist.")
    else:
        try:
            normalized = [str(UUID(item)) for item in tenant_ids]
            if len(normalized) != len(set(normalized)):
                errors.append("Worker tenant UUID allowlist must not contain duplicates.")
        except (ValueError, AttributeError):
            errors.append("Every worker tenant allowlist entry must be a valid UUID.")

    raw_bindings = env.get("ZENTRAX_CLOUD_IDENTITY_BINDINGS", "").strip()
    try:
        bindings = json.loads(raw_bindings)
        if not isinstance(bindings, list) or not bindings:
            raise ValueError
        seen: set[tuple[str, str, str]] = set()
        required_by_provider = {
            "aws": ("role_arn", "external_id_secret_arn"),
            "azure": ("azure_tenant_id", "azure_client_id", "client_secret_arn"),
            "gcp": ("service_account_secret_arn",),
        }
        for item in bindings:
            if not isinstance(item, dict):
                raise ValueError
            tenant_id = str(UUID(item.get("tenant_id", "")))
            provider = item.get("provider")
            reference = item.get("credential_reference")
            if provider not in required_by_provider or not isinstance(reference, str) or not reference.strip():
                raise ValueError
            identity = (tenant_id, provider, reference)
            if identity in seen:
                errors.append("Cloud identity bindings contain a duplicate tenant/provider/reference tuple.")
            seen.add(identity)
            for field in required_by_provider[provider]:
                if not isinstance(item.get(field), str) or not item[field].strip():
                    errors.append(f"Cloud identity binding for {provider} is missing a required identity/secret reference.")
                    break
            # Raw credential material must never be embedded in a binding.
            forbidden = {"secret", "client_secret", "private_key", "access_key", "session_token", "password"}
            if any(key.lower() in forbidden for key in item):
                errors.append("Cloud identity bindings must contain secret-manager references, not raw credentials.")
    except (json.JSONDecodeError, TypeError, ValueError, AttributeError):
        errors.append("ZENTRAX_CLOUD_IDENTITY_BINDINGS must be a non-empty JSON array of valid tenant-bound provider bindings.")

    oidc_fields = (
        "ZENTRAX_OIDC_ISSUER",
        "ZENTRAX_OIDC_CLIENT_ID",
        "ZENTRAX_OIDC_REDIRECT_URI",
        "ZENTRAX_OIDC_TENANT_ID",
    )
    missing_oidc = [key for key in oidc_fields if not env.get(key, "").strip()]
    if missing_oidc:
        errors.append("OIDC staging configuration is incomplete: " + ", ".join(missing_oidc) + ".")
    else:
        if not _https_url(env["ZENTRAX_OIDC_ISSUER"]) or not _https_url(env["ZENTRAX_OIDC_REDIRECT_URI"]):
            errors.append("OIDC issuer and redirect URI must both use HTTPS.")
        try:
            UUID(env["ZENTRAX_OIDC_TENANT_ID"])
        except ValueError:
            errors.append("ZENTRAX_OIDC_TENANT_ID must be a valid UUID.")

    missing_smtp = [key for key in REQUIRED_SMTP if not env.get(key, "").strip()]
    if missing_smtp:
        errors.append("Alert delivery configuration is incomplete: " + ", ".join(missing_smtp) + ".")

    if env.get("ZENTRAX_WORKER_METRICS_BIND", "0.0.0.0") in {"127.0.0.1", "localhost"}:
        errors.append("Worker metrics must bind to the private container interface for service-network scraping.")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, help="Optional untracked environment file to validate.")
    args = parser.parse_args()
    env = dict(os.environ)
    if args.env_file:
        try:
            load_env_file(args.env_file, env)
        except (OSError, ValueError) as exc:
            print(f"BLOCKED: {exc}", file=sys.stderr)
            return 2

    errors = validate_staging_config(env)
    if errors:
        print("STAGING PREFLIGHT: BLOCKED")
        for error in errors:
            print(f"- {error}")
        return 1
    print("STAGING PREFLIGHT: CONFIGURATION CHECKS PASSED")
    print("This validates configuration shape only; it does not test live cloud, IdP, SMTP, database recovery, or security.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
