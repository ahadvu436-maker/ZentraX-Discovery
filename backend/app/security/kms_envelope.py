"""AWS KMS envelope encryption for tenant-bound sensitive fields.

The application never stores plaintext data keys. KMS encrypts each generated
AES-256 data key under a customer-managed symmetric key; ciphertext stores only
the encrypted data key, nonce and authenticated ciphertext. IAM permissions
must be scoped to the configured key and rotation must be enabled on that key.
"""
from __future__ import annotations

import base64
import json
import os
from typing import Any
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class KmsEnvelopeError(RuntimeError):
    """Raised when KMS envelope encryption or decryption fails."""


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii")


def _unb64(value: Any) -> bytes:
    if not isinstance(value, str) or len(value) > 65536:
        raise KmsEnvelopeError("Encrypted field envelope is malformed.")
    try:
        return base64.urlsafe_b64decode(value.encode("ascii"))
    except Exception as exc:
        raise KmsEnvelopeError("Encrypted field envelope is malformed.") from exc


class KmsEnvelopeCipher:
    def __init__(self, *, key_id: str | None = None, client: Any | None = None) -> None:
        self.key_id = key_id or os.getenv("ZENTRAX_KMS_KEY_ID")
        if not isinstance(self.key_id, str) or not self.key_id.strip():
            raise KmsEnvelopeError("ZENTRAX_KMS_KEY_ID must identify a customer-managed KMS key.")
        if client is None:
            try:
                import boto3
                client = boto3.client("kms")
            except Exception as exc:
                raise KmsEnvelopeError("AWS KMS client is unavailable.") from exc
        self.client = client

    @staticmethod
    def _context(tenant_id: str) -> dict[str, str]:
        try:
            normalized = str(UUID(tenant_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise KmsEnvelopeError("A valid tenant UUID is required for KMS encryption.") from exc
        return {"application": "zentrax-discovery", "tenant_id": normalized, "purpose": "sensitive-field"}

    def encrypt(self, plaintext: str, *, tenant_id: str) -> str:
        if not isinstance(plaintext, str):
            raise TypeError("Only text values can be encrypted.")
        context = self._context(tenant_id)
        try:
            generated = self.client.generate_data_key(
                KeyId=self.key_id, KeySpec="AES_256", EncryptionContext=context
            )
            key = generated["Plaintext"]
            encrypted_key = generated["CiphertextBlob"]
            if len(key) != 32 or not encrypted_key:
                raise ValueError("KMS returned an invalid data key.")
            nonce = os.urandom(12)
            ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), json.dumps(context, sort_keys=True).encode())
            return json.dumps({
                "v": 1, "alg": "AES-256-GCM", "key_id": self.key_id,
                "encrypted_data_key": _b64(encrypted_key),
                "nonce": _b64(nonce), "ciphertext": _b64(ciphertext),
            }, sort_keys=True, separators=(",", ":"))
        except Exception as exc:
            raise KmsEnvelopeError("KMS envelope encryption failed.") from exc

    def decrypt(self, envelope: str, *, tenant_id: str) -> str:
        if not isinstance(envelope, str) or len(envelope) > 1_000_000:
            raise KmsEnvelopeError("Encrypted field envelope is malformed.")
        try:
            payload = json.loads(envelope)
            if not isinstance(payload, dict) or payload.get("v") != 1 or payload.get("alg") != "AES-256-GCM":
                raise ValueError("Unsupported envelope format.")
            if payload.get("key_id") != self.key_id:
                raise ValueError("Envelope KMS key does not match configured key.")
            context = self._context(tenant_id)
            response = self.client.decrypt(
                CiphertextBlob=_unb64(payload.get("encrypted_data_key")),
                KeyId=self.key_id, EncryptionContext=context,
            )
            key = response["Plaintext"]
            if len(key) != 32:
                raise ValueError("KMS returned an invalid data key.")
            plaintext = AESGCM(key).decrypt(
                _unb64(payload.get("nonce")),
                _unb64(payload.get("ciphertext")),
                json.dumps(context, sort_keys=True).encode(),
            )
            return plaintext.decode("utf-8")
        except KmsEnvelopeError:
            raise
        except Exception as exc:
            raise KmsEnvelopeError("KMS envelope decryption failed.") from exc
