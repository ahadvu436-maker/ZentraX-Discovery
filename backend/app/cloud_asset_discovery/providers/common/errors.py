"""One translation from transport failures to structured errors. Provider text is never copied."""
from __future__ import annotations

from models.discovery_error import CredentialError, DiscoveryException, ProviderError, RateLimitError


def parse_retry_after(value: str | None) -> float | None:
    try:
        return min(max(float(value), 0.0), 300.0) if value else None
    except ValueError:
        return None


def http_error(status: int, *, code: str = "", retry_after: str | None = None) -> DiscoveryException:
    details = {"status": str(status), "provider_code": code[:80]}
    if status == 429:
        return RateLimitError("Provider rate limit", retry_after=parse_retry_after(retry_after),
                              details=details)
    if status == 401:
        return CredentialError("Provider rejected the credential", details=details)
    if status == 403:
        return ProviderError("Provider denied access", details=details)
    return ProviderError("Provider request failed", retryable=status >= 500 or status == 408,
                         details=details)
