"""Fail-closed preflight for AWS KMS and Secrets Manager rotation controls.

This is a read-only deployment gate. It never reads secret values, changes key
settings, invokes rotation Lambdas, or modifies customer resources.
"""
from __future__ import annotations

import json
import os
from typing import Any


def inspect_rotation(*, kms: Any, secrets: Any, key_id: str, secret_arns: list[str]) -> dict[str, Any]:
    if not key_id:
        raise ValueError("ZENTRAX_KMS_KEY_ID is required")
    if len(set(secret_arns)) != len(secret_arns):
        raise ValueError("Secret ARN references must be unique")
    key = kms.describe_key(KeyId=key_id).get("KeyMetadata", {})
    if (key.get("KeyManager") != "CUSTOMER" or key.get("KeySpec") != "SYMMETRIC_DEFAULT"
            or key.get("KeyUsage") != "ENCRYPT_DECRYPT" or key.get("Enabled") is not True):
        raise RuntimeError("Configured KMS key is not an enabled customer-managed symmetric encryption key")
    rotation = kms.get_key_rotation_status(KeyId=key_id)
    if rotation.get("KeyRotationEnabled") is not True:
        raise RuntimeError("Automatic KMS key rotation is not enabled")
    secret_results = []
    for arn in secret_arns:
        if not isinstance(arn, str) or not arn.startswith("arn:") or ":secretsmanager:" not in arn:
            raise ValueError("A configured secret reference is not a Secrets Manager ARN")
        metadata = secrets.describe_secret(SecretId=arn)
        if metadata.get("RotationEnabled") is not True:
            raise RuntimeError("Automatic rotation is not enabled for one or more configured secrets")
        secret_results.append({
            "secret_arn": arn,
            "rotation_enabled": True,
            "last_rotated": metadata.get("LastRotatedDate").isoformat() if metadata.get("LastRotatedDate") else None,
            "next_rotation": metadata.get("NextRotationDate").isoformat() if metadata.get("NextRotationDate") else None,
        })
    return {
        "kms_key_id": key_id,
        "kms_key_enabled": True,
        "kms_automatic_rotation_enabled": True,
        "secrets": secret_results,
    }


def main() -> None:
    import boto3
    key_id = os.getenv("ZENTRAX_KMS_KEY_ID", "").strip()
    try:
        bindings = json.loads(os.getenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", "[]"))
    except json.JSONDecodeError as exc:
        raise SystemExit("Cloud identity bindings are invalid JSON") from exc
    if not isinstance(bindings, list):
        raise SystemExit("Cloud identity bindings must be a JSON array")
    secret_arns = sorted({
        item.get(field)
        for item in bindings if isinstance(item, dict)
        for field in ("external_id_secret_arn", "client_secret_arn", "service_account_secret_arn")
        if item.get(field)
    })
    session = boto3.Session()
    try:
        report = inspect_rotation(
            kms=session.client("kms"),
            secrets=session.client("secretsmanager"),
            key_id=key_id,
            secret_arns=secret_arns,
        )
    except Exception as exc:
        raise SystemExit(f"Managed key/secret rotation preflight failed: {type(exc).__name__}") from exc
    print(json.dumps(report, sort_keys=True, default=str))


if __name__ == "__main__":
    main()
