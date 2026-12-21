import json
import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.app.security.kms_envelope import KmsEnvelopeCipher, KmsEnvelopeError

TENANT = "11111111-1111-4111-8111-111111111111"


class FakeKms:
    def __init__(self):
        self.keys = {}

    def generate_data_key(self, *, KeyId, KeySpec, EncryptionContext):
        key = os.urandom(32)
        blob = b"wrapped:" + key
        self.keys[blob] = (key, EncryptionContext, KeyId)
        return {"Plaintext": key, "CiphertextBlob": blob}

    def decrypt(self, *, CiphertextBlob, KeyId, EncryptionContext):
        key, context, key_id = self.keys[CiphertextBlob]
        if context != EncryptionContext or key_id != KeyId:
            raise ValueError("context mismatch")
        return {"Plaintext": key}


def test_kms_envelope_round_trip_and_tenant_binding():
    kms = FakeKms()
    cipher = KmsEnvelopeCipher(key_id="arn:aws:kms:us-east-1:123456789012:key/example", client=kms)
    token = cipher.encrypt("private infrastructure data", tenant_id=TENANT)
    assert "private infrastructure data" not in token
    assert cipher.decrypt(token, tenant_id=TENANT) == "private infrastructure data"
    with pytest.raises(KmsEnvelopeError):
        cipher.decrypt(token, tenant_id="22222222-2222-4222-8222-222222222222")


def test_kms_envelope_rejects_invalid_tenant_and_wrong_key():
    cipher = KmsEnvelopeCipher(key_id="key-a", client=FakeKms())
    with pytest.raises(KmsEnvelopeError):
        cipher.encrypt("x", tenant_id="not-a-uuid")
    token = cipher.encrypt("x", tenant_id=TENANT)
    other = KmsEnvelopeCipher(key_id="key-b", client=FakeKms())
    with pytest.raises(KmsEnvelopeError):
        other.decrypt(token, tenant_id=TENANT)


def test_kms_envelope_authenticates_ciphertext():
    cipher = KmsEnvelopeCipher(key_id="key-a", client=FakeKms())
    token = json.loads(cipher.encrypt("x", tenant_id=TENANT))
    token["ciphertext"] = "AAAA"
    with pytest.raises(KmsEnvelopeError):
        cipher.decrypt(json.dumps(token), tenant_id=TENANT)
