"""Tamper-evident audit event hashing helpers.

Production must store hashes in append-only/WORM storage and keep its HMAC key
outside the application database.
"""
from __future__ import annotations
import hashlib
import hmac
import json
from typing import Any, Iterable

GENESIS_HASH = "0" * 64

def event_hash(event: dict[str, Any], *, previous_hash: str, key: str) -> str:
    if not key:
        raise ValueError("Audit integrity key is required")
    payload = {"previous_hash": previous_hash, "event": event}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()

def verify_chain(events: Iterable[dict[str, Any]], *, key: str) -> bool:
    previous = GENESIS_HASH
    for item in events:
        event = item.get("event")
        supplied_previous = item.get("previous_hash")
        supplied_hash = item.get("event_hash")
        if not isinstance(event, dict) or supplied_previous != previous or not isinstance(supplied_hash, str):
            return False
        expected = event_hash(event, previous_hash=previous, key=key)
        if not hmac.compare_digest(expected, supplied_hash):
            return False
        previous = supplied_hash
    return True
