"""Structured errors: serialisable records plus the exception hierarchy."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import ClassVar, Mapping


class ErrorCode(str, Enum):
    INTERNAL = "internal_error"
    INVALID_REQUEST = "invalid_request"
    CONFIGURATION = "configuration_error"
    NOT_FOUND = "not_found"
    TENANT_ISOLATION = "tenant_isolation_violation"
    AUTHORIZATION = "authorization_denied"
    GRANT = "grant_invalid"
    SCOPE = "scope_invalid"
    CREDENTIAL = "credential_error"
    PROVIDER = "provider_error"
    RATE_LIMITED = "rate_limited"
    TIMEOUT = "timeout"
    JOB_STATE = "invalid_job_state"


@dataclass(frozen=True, slots=True)
class DiscoveryError:
    """Safe-to-persist error record. Never put secrets in `message` or `details`."""
    tenant_id: str
    code: ErrorCode
    message: str
    retryable: bool = False
    provider: str | None = None
    resource_type: str | None = None
    region: str | None = None
    details: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    occurred_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class DiscoveryException(Exception):
    code: ClassVar[ErrorCode] = ErrorCode.INTERNAL
    default_retryable: ClassVar[bool] = False

    def __init__(self, message: str, *, retryable: bool | None = None,
                 details: Mapping[str, str] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.retryable = self.default_retryable if retryable is None else retryable
        self.details: Mapping[str, str] = MappingProxyType(dict(details or {}))


class InvalidRequestError(DiscoveryException):
    code = ErrorCode.INVALID_REQUEST


class ConfigurationError(DiscoveryException):
    code = ErrorCode.CONFIGURATION


class NotFoundError(DiscoveryException):
    code = ErrorCode.NOT_FOUND


class TenantIsolationError(DiscoveryException):
    code = ErrorCode.TENANT_ISOLATION


class AuthorizationError(DiscoveryException):
    code = ErrorCode.AUTHORIZATION


class GrantError(DiscoveryException):
    code = ErrorCode.GRANT


class ScopeError(DiscoveryException):
    code = ErrorCode.SCOPE


class CredentialError(DiscoveryException):
    code = ErrorCode.CREDENTIAL


class ProviderError(DiscoveryException):
    code = ErrorCode.PROVIDER


class RateLimitError(ProviderError):
    code = ErrorCode.RATE_LIMITED
    default_retryable = True

    def __init__(self, message: str, *, retry_after: float | None = None,
                 details: Mapping[str, str] | None = None) -> None:
        super().__init__(message, details=details)
        self.retry_after = retry_after


class DiscoveryTimeoutError(DiscoveryException):
    code = ErrorCode.TIMEOUT
    default_retryable = True


class JobStateError(DiscoveryException):
    code = ErrorCode.JOB_STATE
