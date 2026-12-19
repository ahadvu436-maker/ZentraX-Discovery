import os
import pytest
from cryptography.fernet import Fernet
from backend.app.security.audit_integrity import GENESIS_HASH, event_hash, verify_chain
from backend.app.security.encryption import EncryptedValueError, decrypt_text, encrypt_text
from backend.app.security.rate_limit import FixedWindowRateLimiter
from backend.app.security.secrets import EnvironmentSecretProvider, SecretNotFoundError

def test_encryption_round_trip_and_tamper_detection():
    key = Fernet.generate_key().decode("ascii")
    encrypted = encrypt_text("customer-sensitive-value", key=key)
    assert encrypted != "customer-sensitive-value"
    assert decrypt_text(encrypted, key=key) == "customer-sensitive-value"
    with pytest.raises(EncryptedValueError):
        decrypt_text(encrypted[:-2] + "xx", key=key)

def test_secret_provider_validates_names_and_missing_values(monkeypatch):
    provider = EnvironmentSecretProvider()
    monkeypatch.setenv("ZENTRAX_TEST_SECRET", "not-for-logs")
    assert provider.get("ZENTRAX_TEST_SECRET") == "not-for-logs"
    with pytest.raises(ValueError):
        provider.get("../secret")
    with pytest.raises(SecretNotFoundError):
        provider.get("ZENTRAX_MISSING_SECRET")

def test_audit_chain_detects_modified_event_and_broken_link():
    key = "test-only-audit-key"
    first = {"action": "scan.created", "resource_id": "scan-1"}
    first_hash = event_hash(first, previous_hash=GENESIS_HASH, key=key)
    second = {"action": "report.read", "resource_id": "scan-1"}
    second_hash = event_hash(second, previous_hash=first_hash, key=key)
    chain = [
        {"event": first, "previous_hash": GENESIS_HASH, "event_hash": first_hash},
        {"event": second, "previous_hash": first_hash, "event_hash": second_hash},
    ]
    assert verify_chain(chain, key=key)
    chain[0]["event"]["resource_id"] = "tampered"
    assert not verify_chain(chain, key=key)

def test_rate_limiter_blocks_after_limit_and_resets_window():
    now = [0.0]
    limiter = FixedWindowRateLimiter(limit=2, window_seconds=60, clock=lambda: now[0])
    assert limiter.allow("client-a")
    assert limiter.allow("client-a")
    assert not limiter.allow("client-a")
    assert limiter.allow("client-b")
    now[0] = 60.0
    assert limiter.allow("client-a")
