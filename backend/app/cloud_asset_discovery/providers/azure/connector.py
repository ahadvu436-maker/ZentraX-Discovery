"""Azure Resource Manager boundary (REST)."""
from __future__ import annotations

import re
from typing import AsyncIterator, Mapping

from core.pagination import Page, paginate
from core.retry_manager import RetryManager
from core.scan_manager import ScanContext
from models.discovery_error import InvalidRequestError
from providers.common.normalization import items, required, text
from providers.common.rest import BearerJsonClient, JsonClient
from providers.common.retry import call_with_retry

ARM = "https://management.azure.com"


def default_azure_client(context: ScanContext) -> JsonClient:
    return BearerJsonClient(context.credential.reveal("access_token"), "management.azure.com")


class AzureReader:
    def __init__(self, client: JsonClient, retry: RetryManager, context: ScanContext) -> None:
        subscription = context.account.external_id
        if not re.fullmatch(r"[0-9a-fA-F-]{36}", subscription):
            raise InvalidRequestError("Invalid Azure subscription id")
        self.subscription_path = f"/subscriptions/{subscription}"
        self._client = client
        self._retry = retry

    async def list(self, path: str, api_version: str) -> AsyncIterator[Mapping[str, object]]:
        async def fetch(token: str | None) -> Page[Mapping[str, object]]:
            url = token or f"{ARM}{path}"
            params = {} if token else {"api-version": api_version}
            data = await call_with_retry(
                self._retry, lambda: self._client.get_json(url, params))
            return Page(tuple(items(data, "value")), text(data, "nextLink") or None)

        async for item in paginate(fetch):
            yield item


def arm_id(data: object, path: str = "id") -> str:
    """ARM ids are case-insensitive; lower-case so relationships match."""
    return required(data, path).lower()
