"""AWS SDK boundary. Tests replace AwsClient; only this file and authentication touch boto3."""
from __future__ import annotations

import asyncio
from typing import Any, AsyncIterator, Mapping, Protocol

from core.pagination import Page, paginate
from core.retry_manager import RetryManager
from core.scan_manager import ScanContext
from models.discovery_error import (CredentialError, DiscoveryException, ProviderError,
                                    RateLimitError)
from providers.common.errors import http_error
from providers.common.normalization import items, text
from providers.common.retry import call_with_retry

_THROTTLES = {"Throttling", "ThrottlingException", "RequestLimitExceeded", "SlowDown",
              "TooManyRequestsException"}
_BAD_CREDENTIAL = {"ExpiredToken", "RequestExpired", "AuthFailure", "InvalidClientTokenId"}


class AwsClient(Protocol):
    async def call(self, service: str, region: str, operation: str,
                   params: Mapping[str, object]) -> Mapping[str, object]: ...


def translate_aws_error(exc: Exception) -> DiscoveryException:
    from botocore.exceptions import BotoCoreError, ClientError
    if isinstance(exc, ClientError):
        code = str(exc.response.get("Error", {}).get("Code", ""))
        status = int(exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 400))
        if code in _THROTTLES:
            return RateLimitError("Provider rate limit", details={"provider_code": code})
        if code in _BAD_CREDENTIAL:
            return CredentialError("Provider rejected the credential",
                                   details={"provider_code": code})
        return http_error(status, code=code)
    if isinstance(exc, BotoCoreError):
        from botocore.exceptions import ConnectionError as BotoConnectionError, HTTPClientError
        return ProviderError("AWS SDK failure",
                             retryable=isinstance(exc, (BotoConnectionError, HTTPClientError)),
                             details={"exception_type": type(exc).__name__})
    return ProviderError("AWS SDK failure", details={"exception_type": type(exc).__name__})


class Boto3AwsClient:
    """One instance per scan; scans call sequentially."""

    def __init__(self, context: ScanContext) -> None:
        self._credential = context.credential
        self._clients: dict[tuple[str, str], Any] = {}

    async def call(self, service: str, region: str, operation: str,
                   params: Mapping[str, object]) -> Mapping[str, object]:
        if not operation.startswith(("list_", "describe_")):
            raise ProviderError("Only read operations are allowed")
        return await asyncio.to_thread(self._invoke, service, region, operation, dict(params))

    def _invoke(self, service: str, region: str, operation: str,
                params: dict[str, object]) -> Mapping[str, object]:
        import boto3
        from botocore.config import Config
        try:
            client = self._clients.get((service, region))
            if client is None:
                session = boto3.session.Session(
                    aws_access_key_id=self._credential.reveal("access_key_id"),
                    aws_secret_access_key=self._credential.reveal("secret_access_key"),
                    aws_session_token=self._credential.reveal("session_token"))
                client = session.client(service, region_name=region, config=Config(
                    connect_timeout=5, read_timeout=30,
                    retries={"total_max_attempts": 1, "mode": "standard"}))
                self._clients[(service, region)] = client
            response: Mapping[str, object] = getattr(client, operation)(**params)
            return response
        except DiscoveryException:
            raise
        except Exception as exc:
            raise translate_aws_error(exc) from None


class AwsReader:
    """Retried, paginated reads shared by all AWS service files."""

    def __init__(self, client: AwsClient, retry: RetryManager) -> None:
        self._client = client
        self._retry = retry

    async def call(self, service: str, region: str, operation: str,
                   **params: object) -> Mapping[str, object]:
        return await call_with_retry(
            self._retry, lambda: self._client.call(service, region, operation, params))

    async def pages(self, service: str, region: str, operation: str, result_key: str,
                    *, request_token: str = "NextToken", response_token: str = "NextToken",
                    **params: object) -> AsyncIterator[Mapping[str, object]]:
        async def fetch(token: str | None) -> Page[Mapping[str, object]]:
            extra: dict[str, object] = {request_token: token} if token else {}
            data = await self.call(service, region, operation, **params, **extra)
            return Page(tuple(items(data, result_key)), text(data, response_token) or None)

        async for item in paginate(fetch):
            yield item
