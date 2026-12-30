"""Google Cloud REST boundary."""
from __future__ import annotations

import re
from typing import AsyncIterator, Mapping

from core.pagination import Page, paginate
from core.retry_manager import RetryManager
from core.scan_manager import ScanContext
from models.discovery_error import InvalidRequestError
from providers.common.normalization import get_path, items, text
from providers.common.rest import BearerJsonClient, JsonClient
from providers.common.retry import call_with_retry

COMPUTE = "https://compute.googleapis.com/compute/v1/projects"


def default_gcp_client(context: ScanContext) -> JsonClient:
    return BearerJsonClient(context.credential.reveal("access_token"), ".googleapis.com")


class GcpReader:
    def __init__(self, client: JsonClient, retry: RetryManager, context: ScanContext) -> None:
        project = context.account.external_id
        if not re.fullmatch(r"[a-z][a-z0-9.:-]{4,62}", project) or ".." in project:
            raise InvalidRequestError("Invalid GCP project id")
        self.project = project
        self._client = client
        self._retry = retry

    async def _pages(self, url: str, params: Mapping[str, str]
                     ) -> AsyncIterator[Mapping[str, object]]:
        """Yields whole response bodies across pageToken pages."""
        async def fetch(token: str | None) -> Page[Mapping[str, object]]:
            query = {**params, **({"pageToken": token} if token else {})}
            data = await call_with_retry(
                self._retry, lambda: self._client.get_json(url, query))
            return Page((data,), text(data, "nextPageToken") or None)

        async for page in paginate(fetch):
            yield page

    async def list(self, url: str, key: str = "items", **params: str
                   ) -> AsyncIterator[Mapping[str, object]]:
        async for body in self._pages(url, params):
            for item in items(body, key):
                yield item

    async def aggregated(self, collection: str, page_size: int
                         ) -> AsyncIterator[tuple[str, Mapping[str, object]]]:
        """Compute aggregatedList: yields (scope such as 'zones/x', item)."""
        url = f"{COMPUTE}/{self.project}/aggregated/{collection}"
        async for body in self._pages(url, {"maxResults": str(page_size)}):
            scopes = get_path(body, "items")
            if isinstance(scopes, Mapping):
                for scope, bucket in scopes.items():
                    for item in items(bucket, collection):
                        yield str(scope), item


def resource_path(url: str) -> str:
    """Canonical native id: 'projects/...' from a selfLink or partial URL."""
    index = url.find("projects/")
    return url[index:] if index >= 0 else url


def last_segment(url: str) -> str:
    return url.rsplit("/", 1)[-1]
