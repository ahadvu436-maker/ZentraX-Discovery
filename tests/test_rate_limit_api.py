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


class BrokenBackend:
    def allow(self, key):
        from backend.app.security.distributed_rate_limit import RateLimitBackendUnavailable
        raise RateLimitBackendUnavailable("redis unavailable")


def test_rate_limit_backend_failure_fails_closed(monkeypatch):
    monkeypatch.setattr(main, "rate_limiter", BrokenBackend())
    with TestClient(main.app) as client:
        response = client.get("/api/v1/scans", headers={"X-API-Key": "not-reached"})
    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
