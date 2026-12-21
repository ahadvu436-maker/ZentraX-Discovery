"""Security response headers for the Zero Trust API boundary.

This middleware is defense in depth. It does not replace authentication,
authorization, tenant isolation, TLS termination, or a restrictive proxy.
"""
from __future__ import annotations

from typing import Any


class ZeroTrustResponseHeadersMiddleware:
    """Apply conservative browser-facing headers without trusting proxy headers."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        is_api = path.startswith("/api/")
        is_https = scope.get("scheme") == "https"

        async def send_with_security_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers", []))
                # Remove framework/server identity headers rather than disclose them.
                headers = [
                    (name, value) for name, value in headers
                    if name.lower() not in (b"server", b"x-powered-by")
                ]
                security = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
                    (b"x-frame-options", b"DENY"),
                ]
                if is_api:
                    security.extend([
                        (b"cache-control", b"no-store"),
                        (b"pragma", b"no-cache"),
                        (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'; base-uri 'none'"),
                    ])
                if is_https:
                    security.append((b"strict-transport-security", b"max-age=31536000"))
                existing = {name.lower() for name, _ in headers}
                headers.extend((name, value) for name, value in security if name not in existing)
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_security_headers)
