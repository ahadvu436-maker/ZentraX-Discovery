from __future__ import annotations

import asyncio
import logging

from ..models.discovery_error import DiscoveryError, DiscoveryException, ErrorCode

logger = logging.getLogger("cloud_asset_discovery")


class ErrorHandler:
    def normalize(self, exc: Exception, *, tenant_id: str, provider: str | None = None,
                  resource_type: str | None = None, region: str | None = None) -> DiscoveryError:
        """Convert to a safe record. Unknown exception text is never exposed or logged."""
        if isinstance(exc, DiscoveryException):
            code, message, retryable, details = exc.code, exc.message, exc.retryable, exc.details
        elif isinstance(exc, (TimeoutError, asyncio.TimeoutError)):
            code, message, retryable, details = ErrorCode.TIMEOUT, "Operation timed out", True, {}
        else:
            code, message, retryable = ErrorCode.INTERNAL, "Unexpected internal error", False
            details = {"exception_type": type(exc).__name__}
        logger.warning("discovery error tenant=%s code=%s resource=%s region=%s",
                       tenant_id, code.value, resource_type, region)
        return DiscoveryError(tenant_id, code, message, retryable, provider,
                              resource_type, region, details)
