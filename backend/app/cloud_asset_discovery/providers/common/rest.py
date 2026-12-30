"""Bearer-token JSON GET boundary shared by Azure and GCP."""
from __future__ import annotations

import asyncio
import json
from typing import Mapping, Protocol
from urllib.parse import urlsplit

from models.discovery_error import DiscoveryException, ProviderError
from providers.common.errors import http_error


class JsonClient(Protocol):
    async def get_json(self, url: str, params: Mapping[str, str]) -> Mapping[str, object]: ...


class BearerJsonClient:
    def __init__(self, token: str, allowed_host: str) -> None:
        self._token = token
        self._allowed_host = allowed_host  # exact host, or ".suffix"

    def check_url(self, url: str) -> None:
        """Pagination links come from responses: never send the token elsewhere."""
        parts = urlsplit(url)
        host = parts.hostname or ""
        allowed = (host.endswith(self._allowed_host) if self._allowed_host.startswith(".")
                   else host == self._allowed_host)
        if parts.scheme != "https" or not allowed or parts.username:
            raise ProviderError("Refused to send credential to an unexpected host")

    async def get_json(self, url: str, params: Mapping[str, str]) -> Mapping[str, object]:
        self.check_url(url)
        return await asyncio.to_thread(self._get, url, dict(params))

    def _get(self, url: str, params: dict[str, str]) -> Mapping[str, object]:
        import requests
        try:
            response = requests.get(url, params=params, timeout=(5, 30), allow_redirects=False,
                                    headers={"Authorization": f"Bearer {self._token}"})
            if response.status_code != 200:
                raise http_error(response.status_code,
                                 retry_after=response.headers.get("Retry-After"))
            body = json.loads(response.content)
        except DiscoveryException:
            raise
        except (requests.ConnectionError, requests.Timeout):
            raise ProviderError("Provider connection failed", retryable=True) from None
        except Exception as exc:
            raise ProviderError("Invalid provider response",
                                details={"exception_type": type(exc).__name__}) from None
        if not isinstance(body, dict):
            raise ProviderError("Invalid provider response")
        return body
