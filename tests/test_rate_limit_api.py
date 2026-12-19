import hashlib
import json
from fastapi.testclient import TestClient
from backend.app import main

class BlockAll:
    def allow(self, key):
        return False

def test_api_rate_limit_returns_429(monkeypatch):
    monkeypatch.setattr(main, "rate_limiter", BlockAll())
    with TestClient(main.app) as client:
        response = client.get("/api/v1/scans", headers={"X-API-Key": "not-reached"})
    assert response.status_code == 429
