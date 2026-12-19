"""Versioned field-encryption keys and managed-secret adapters.

Key material is supplied by a secret manager; this module never generates, logs,
or persists production keys. Rotation re-encrypts values explicitly supplied by
the caller and returns new ciphertext without modifying the source collection.
"""
from __future__ import annotations
import json
import re
from typing import Protocol, Iterable
from cryptography.fernet import Fernet, InvalidToken

_KEY_ID = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")

class SecretProvider(Protocol):
    def get(self, name: str) -> str: ...

class KeyRotationError(ValueError):
    """Ciphertext cannot be decrypted or key configuration is invalid."""

class AwsSecretsManagerProvider:
    """Read a JSON secret from AWS Secrets Manager using workload credentials."""
    def __init__(self, client=None):
        if client is None:
            try:
                import boto3
            except ImportError as exc:
                raise RuntimeError("boto3 is required for AWS Secrets Manager") from exc
            client = boto3.client("secretsmanager")
        self._client = client

    def get(self, name: str) -> str:
        if not isinstance(name, str) or not name.startswith("/") or len(name) > 512:
            raise ValueError("secret name must be an absolute Secrets Manager path")
        response = self._client.get_secret_value(SecretId=name, VersionStage="AWSCURRENT")
        value = response.get("SecretString")
        if not isinstance(value, str) or not value:
            raise KeyRotationError("managed secret has no SecretString value")
        return value

class VersionedFernetKeyring:
    """Encrypt with the active key and decrypt using retained historical keys."""
    def __init__(self, *, active_key_id: str, keys: dict[str, str]):
        if not _KEY_ID.fullmatch(active_key_id) or active_key_id not in keys:
            raise KeyRotationError("active key ID is missing or invalid")
        self._active = active_key_id
        self._keys = {}
        for key_id, key_value in keys.items():
            if not _KEY_ID.fullmatch(key_id):
                raise KeyRotationError("invalid key ID")
            try:
                self._keys[key_id] = Fernet(key_value.encode("ascii"))
            except (ValueError, UnicodeEncodeError) as exc:
                raise KeyRotationError("invalid Fernet key material") from exc

    @classmethod
    def from_secret_provider(cls, provider: SecretProvider, secret_name: str):
        try:
            config = json.loads(provider.get(secret_name))
            active = config["active_key_id"]
            keys = config["keys"]
        except (KeyError, TypeError, json.JSONDecodeError) as exc:
            raise KeyRotationError("managed key configuration is invalid") from exc
        if not isinstance(keys, dict) or not isinstance(active, str):
            raise KeyRotationError("managed key configuration is invalid")
        return cls(active_key_id=active, keys=keys)

    @property
    def active_key_id(self) -> str:
        return self._active

    def encrypt(self, plaintext: str) -> str:
        if not isinstance(plaintext, str):
            raise TypeError("plaintext must be text")
        token = self._keys[self._active].encrypt(plaintext.encode("utf-8")).decode("ascii")
        return f"zxk1.{self._active}.{token}"

    def decrypt(self, ciphertext: str) -> str:
        if not isinstance(ciphertext, str):
            raise KeyRotationError("ciphertext must be text")
        parts = ciphertext.split(".", 2)
        if len(parts) != 3 or parts[0] != "zxk1" or not _KEY_ID.fullmatch(parts[1]):
            raise KeyRotationError("ciphertext envelope is invalid")
        key = self._keys.get(parts[1])
        if key is None:
            raise KeyRotationError("ciphertext key version is not available")
        try:
            return key.decrypt(parts[2].encode("ascii")).decode("utf-8")
        except (InvalidToken, UnicodeEncodeError, UnicodeDecodeError) as exc:
            raise KeyRotationError("ciphertext authentication failed") from exc

    def rotate(self, ciphertexts: Iterable[str]) -> list[str]:
        """Re-encrypt values under the active key; inputs remain unchanged."""
        rotated = []
        for item in ciphertexts:
            plaintext = self.decrypt(item)
            rotated.append(self.encrypt(plaintext))
        return rotated
