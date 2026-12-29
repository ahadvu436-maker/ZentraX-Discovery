"""Versioned field-encryption keys backed by managed secret providers.

Key material is supplied by a secret manager. This module never generates, logs,
or persists production keys. Rotation returns replacement ciphertext and never
mutates a caller's source collection.
"""
from __future__ import annotations

import json
import re
from typing import Iterable, Protocol

from cryptography.fernet import Fernet, InvalidToken

_KEY_ID = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_MAX_KEYS = 32


class SecretProvider(Protocol):
    def get(self, name: str) -> str:
        """Return the current secret value from a trusted managed provider."""


class KeyRotationError(ValueError):
    """Ciphertext or key configuration is invalid."""


class AwsSecretsManagerProvider:
    """Read a secret using the AWS SDK workload credential chain."""

    def __init__(self, client=None):
        if client is None:
            try:
                import boto3
            except ImportError as exc:
                raise RuntimeError("boto3 is required for AWS Secrets Manager") from exc
            client = boto3.client("secretsmanager")
        self._client = client

    def get(self, name: str) -> str:
        if (
            not isinstance(name, str)
            or not name.startswith("/")
            or len(name) > 512
            or name != name.strip()
            or ".." in name.split("/")
        ):
            raise ValueError("secret name must be a bounded absolute Secrets Manager path")
        response = self._client.get_secret_value(
            SecretId=name,
            VersionStage="AWSCURRENT",
        )
        value = response.get("SecretString")
        if not isinstance(value, str) or not value:
            raise KeyRotationError("managed secret has no SecretString value")
        return value


class VersionedFernetKeyring:
    """Encrypt with the active key and decrypt with retained historical keys."""

    def __init__(self, *, active_key_id: str, keys: dict[str, str]):
        if (
            not isinstance(active_key_id, str)
            or not _KEY_ID.fullmatch(active_key_id)
            or not isinstance(keys, dict)
            or not 1 <= len(keys) <= _MAX_KEYS
            or active_key_id not in keys
        ):
            raise KeyRotationError("active key ID or key map is missing or invalid")

        self._active = active_key_id
        self._keys: dict[str, Fernet] = {}
        for key_id, key_value in keys.items():
            if (
                not isinstance(key_id, str)
                or not _KEY_ID.fullmatch(key_id)
                or not isinstance(key_value, str)
            ):
                raise KeyRotationError("key IDs and key values must be valid strings")
            try:
                self._keys[key_id] = Fernet(key_value.encode("ascii"))
            except (ValueError, UnicodeEncodeError) as exc:
                raise KeyRotationError("invalid Fernet key material") from exc

    @classmethod
    def from_secret_provider(
        cls,
        provider: SecretProvider,
        secret_name: str,
    ) -> "VersionedFernetKeyring":
        try:
            config = json.loads(provider.get(secret_name))
        except (TypeError, json.JSONDecodeError) as exc:
            raise KeyRotationError("managed key configuration is invalid") from exc
        if not isinstance(config, dict):
            raise KeyRotationError("managed key configuration is invalid")
        active = config.get("active_key_id")
        keys = config.get("keys")
        if not isinstance(active, str) or not isinstance(keys, dict):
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
        """Re-encrypt supplied values under the active key; never mutate inputs."""
        if isinstance(ciphertexts, (str, bytes)):
            raise TypeError("ciphertexts must be an iterable of ciphertext strings")
        rotated: list[str] = []
        for item in ciphertexts:
            rotated.append(self.encrypt(self.decrypt(item)))
        return rotated
