from __future__ import annotations

import asyncio

from backend.app.security.response_headers import ZeroTrustResponseHeadersMiddleware


def _run(path: str, scheme: str = "https") -> list[tuple[bytes, bytes]]:
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"server", b"uvicorn"), (b"x-powered-by", b"demo")]})
        await send({"type": "http.response.body", "body": b"ok"})

    messages = []
    async def send(message):
        messages.append(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    middleware = ZeroTrustResponseHeadersMiddleware(app)
    asyncio.run(middleware({"type": "http", "path": path, "scheme": scheme}, receive, send))
    return messages[0]["headers"]


def test_api_responses_are_not_cached_and_have_restrictive_csp():
    headers = dict(_run("/api/v1/cloud-discovery/scans"))
    assert headers[b"cache-control"] == b"no-store"
    assert headers[b"pragma"] == b"no-cache"
    assert headers[b"content-security-policy"] == (
        b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
    )


def test_server_identity_headers_are_removed():
    headers = dict(_run("/api/health"))
    assert b"server" not in headers
    assert b"x-powered-by" not in headers


def test_hsts_is_only_added_for_https_scope():
    https_headers = dict(_run("/api/health", "https"))
    http_headers = dict(_run("/api/health", "http"))
    assert https_headers[b"strict-transport-security"] == b"max-age=31536000"
    assert b"strict-transport-security" not in http_headers


def test_non_api_response_does_not_receive_api_csp_or_cache_policy():
    headers = dict(_run("/"))
    assert b"content-security-policy" not in headers
    assert b"cache-control" not in headers
    assert headers[b"x-frame-options"] == b"DENY"
