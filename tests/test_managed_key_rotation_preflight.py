from datetime import datetime, timezone

import pytest

from scripts.managed_key_rotation_preflight import inspect_rotation


class FakeKms:
    def __init__(self, enabled=True):
        self.enabled = enabled

    def describe_key(self, **_kwargs):
        return {"KeyMetadata": {
            "KeyManager": "CUSTOMER", "KeySpec": "SYMMETRIC_DEFAULT",
            "KeyUsage": "ENCRYPT_DECRYPT", "Enabled": True,
        }}

    def get_key_rotation_status(self, **_kwargs):
        return {"KeyRotationEnabled": self.enabled}


class FakeSecrets:
    def __init__(self, enabled=True):
        self.enabled = enabled

    def describe_secret(self, **_kwargs):
        return {
            "RotationEnabled": self.enabled,
            "LastRotatedDate": datetime(2026, 12, 1, tzinfo=timezone.utc),
            "NextRotationDate": datetime(2027, 1, 1, tzinfo=timezone.utc),
        }


def test_rotation_preflight_requires_automatic_kms_and_secret_rotation():
    result = inspect_rotation(
        kms=FakeKms(), secrets=FakeSecrets(),
        key_id="arn:aws:kms:us-east-1:123456789012:key/example",
        secret_arns=["arn:aws:secretsmanager:us-east-1:123456789012:secret:client-AbCdEf"],
    )
    assert result["kms_automatic_rotation_enabled"] is True
    assert result["secrets"][0]["rotation_enabled"] is True


def test_rotation_preflight_fails_if_kms_rotation_is_disabled():
    with pytest.raises(RuntimeError, match="KMS key rotation"):
        inspect_rotation(kms=FakeKms(False), secrets=FakeSecrets(),
                         key_id="key", secret_arns=[])


def test_rotation_preflight_fails_if_secret_rotation_is_disabled():
    with pytest.raises(RuntimeError, match="secret"):
        inspect_rotation(kms=FakeKms(), secrets=FakeSecrets(False),
                         key_id="key", secret_arns=["arn:aws:secretsmanager:us-east-1:123456789012:secret:x-AbCdEf"])
