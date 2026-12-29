import json

import pytest
from cryptography.fernet import Fernet

from backend.app.security.key_rotation import (
    AwsSecretsManagerProvider,
    KeyRotationError,
    VersionedFernetKeyring,
)


class FakeSecrets:
    def __init__(self, value):
        self.value = value
        self.calls = []

    def get_secret_value(self, **kwargs):
        self.calls.append(kwargs)
        return {"SecretString": self.value}


def test_encrypt_decrypt_and_versioned_rotation():
    old = Fernet.generate_key().decode()
    new = Fernet.generate_key().decode()
    old_ring = VersionedFernetKeyring(active_key_id="v1", keys={"v1": old})
    ciphertext = old_ring.encrypt("tenant-sensitive-value")
    rotating = VersionedFernetKeyring(active_key_id="v2", keys={"v1": old, "v2": new})
    rotated = rotating.rotate([ciphertext])
    assert rotating.decrypt(rotated[0]) == "tenant-sensitive-value"
    assert rotated[0].split(".", 2)[1] == "v2"
    assert old_ring.decrypt(ciphertext) == "tenant-sensitive-value"


def test_unknown_key_version_and_tampering_fail_closed():
    key = Fernet.generate_key().decode()
    ring = VersionedFernetKeyring(active_key_id="v2", keys={"v2": key})
    with pytest.raises(KeyRotationError):
        ring.decrypt("zxk1.v1.not-a-token")
    value = ring.encrypt("secret")
    with pytest.raises(KeyRotationError):
        ring.decrypt(value[:-2] + "aa")


def test_managed_secret_provider_reads_only_current_secret_version():
    secret = json.dumps({
        "active_key_id": "v1",
        "keys": {"v1": Fernet.generate_key().decode()},
    })
    client = FakeSecrets(secret)
    provider = AwsSecretsManagerProvider(client=client)
    ring = VersionedFernetKeyring.from_secret_provider(
        provider, "/zentrax/prod/field-keyring"
    )
    assert ring.active_key_id == "v1"
    assert client.calls == [{
        "SecretId": "/zentrax/prod/field-keyring",
        "VersionStage": "AWSCURRENT",
    }]


def test_invalid_secret_paths_and_key_configurations_are_rejected():
    provider = AwsSecretsManagerProvider(client=FakeSecrets("{}"))
    for path in ("bad-path", "/zentrax/../other", "/path "):
        with pytest.raises(ValueError):
            provider.get(path)
    with pytest.raises(KeyRotationError):
        VersionedFernetKeyring(active_key_id="missing", keys={})
    with pytest.raises(KeyRotationError):
        VersionedFernetKeyring.from_secret_provider(provider, "/zentrax/keyring")
