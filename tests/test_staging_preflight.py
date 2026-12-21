import json

from scripts.staging_preflight import validate_staging_config


TENANT = "11111111-1111-4111-8111-111111111111"


def valid_config():
    return {
        "ZENTRAX_ENV": "staging",
        "ZENTRAX_POSTGRES_DSN": "postgresql://app:masked@db.internal:5432/zx?sslmode=verify-full",
        "ZENTRAX_WORKER_TENANT_IDS": TENANT,
        "ZENTRAX_CLOUD_IDENTITY_BINDINGS": json.dumps([
            {
                "tenant_id": TENANT,
                "provider": "aws",
                "credential_reference": "aws-prod-readonly",
                "role_arn": "arn:aws:iam::123456789012:role/ZentraXReadOnly",
                "external_id_secret_arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:zx-external-id-AbCdEf",
            },
            {
                "tenant_id": TENANT,
                "provider": "azure",
                "credential_reference": "azure-readonly",
                "azure_tenant_id": TENANT,
                "azure_client_id": "client-id",
                "client_secret_arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:zx-azure-AbCdEf",
            },
            {
                "tenant_id": TENANT,
                "provider": "gcp",
                "credential_reference": "gcp-readonly",
                "service_account_secret_arn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:zx-gcp-AbCdEf",
            },
        ]),
        "ZENTRAX_OIDC_ISSUER": "https://idp.example.com",
        "ZENTRAX_OIDC_CLIENT_ID": "zentrax-staging",
        "ZENTRAX_OIDC_REDIRECT_URI": "https://staging.example.com/auth/oidc/callback",
        "ZENTRAX_OIDC_TENANT_ID": TENANT,
        "ZENTRAX_SMTP_HOST": "smtp.example.com",
        "ZENTRAX_ALERT_FROM": "alerts@example.com",
        "ZENTRAX_SMTP_USERNAME": "staging-alerts",
        "ZENTRAX_SMTP_PASSWORD": "not-a-real-secret",
        "ZENTRAX_ALERT_TO": "oncall@example.com",
        "ZENTRAX_WORKER_METRICS_BIND": "0.0.0.0",
    }


def test_complete_staging_configuration_passes_shape_checks():
    assert validate_staging_config(valid_config()) == []


def test_staging_requires_postgres_tls_and_worker_allowlist():
    env = valid_config()
    env["ZENTRAX_POSTGRES_DSN"] = "postgresql://app:masked@db/zx"
    env["ZENTRAX_WORKER_TENANT_IDS"] = ""
    errors = validate_staging_config(env)
    assert any("sslmode" in error for error in errors)
    assert any("tenant UUID allowlist" in error for error in errors)


def test_staging_rejects_invalid_cloud_binding_and_raw_secret_fields():
    env = valid_config()
    bindings = json.loads(env["ZENTRAX_CLOUD_IDENTITY_BINDINGS"])
    bindings[0]["client_secret"] = "must-not-be-here"
    env["ZENTRAX_CLOUD_IDENTITY_BINDINGS"] = json.dumps(bindings)
    errors = validate_staging_config(env)
    assert any("raw credentials" in error for error in errors)


def test_staging_requires_https_oidc_and_alert_delivery():
    env = valid_config()
    env["ZENTRAX_OIDC_ISSUER"] = "http://idp.example.com"
    env["ZENTRAX_ALERT_TO"] = ""
    errors = validate_staging_config(env)
    assert any("HTTPS" in error for error in errors)
    assert any("Alert delivery" in error for error in errors)


def test_staging_does_not_echo_secret_values_in_errors():
    env = valid_config()
    env["ZENTRAX_POSTGRES_DSN"] = "postgresql://super-secret-value@db/zx"
    errors = validate_staging_config(env)
    assert errors
    assert all("super-secret-value" not in error for error in errors)
