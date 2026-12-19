"""Authenticated encryption for sensitive application fields using Fernet."""
from __future__ import annotations
import os
from cryptography.fernet import Fernet, InvalidToken

class EncryptionConfigurationError(Exception):
    pass

class EncryptedValueError(Exception):
    pass

def _fernet(key: str | None = None) -> Fernet:
    material = key or os.getenv("ZENTRAX_FIELD_ENCRYPTION_KEY")
    if not material:
        raise EncryptionConfigurationError("ZENTRAX_FIELD_ENCRYPTION_KEY is not configured")
    try:
        return Fernet(material.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        raise EncryptionConfigurationError("Field encryption key is invalid") from exc

def encrypt_text(value: str, *, key: str | None = None) -> str:
    if not isinstance(value, str):
        raise TypeError("Only text values can be encrypted")
    return _fernet(key).encrypt(value.encode("utf-8")).decode("ascii")

def decrypt_text(token: str, *, key: str | None = None) -> str:
    try:
        return _fernet(key).decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeEncodeError, UnicodeDecodeError, AttributeError) as exc:
        raise EncryptedValueError("Encrypted value could not be authenticated or decoded") from exc
