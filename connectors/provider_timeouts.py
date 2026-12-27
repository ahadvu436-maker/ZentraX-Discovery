"""Validated per-request timeout settings and safe provider failure metadata."""
from __future__ import annotations

from dataclasses import dataclass
import math
import os
from typing import Any


_MIN_TIMEOUT_SECONDS = 0.1
_MAX_TIMEOUT_SECONDS = 600.0


def _timeout_from_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a number between 0.1 and 600 seconds.") from exc
    if not math.isfinite(value) or not _MIN_TIMEOUT_SECONDS <= value <= _MAX_TIMEOUT_SECONDS:
        raise ValueError(f"{name} must be a number between 0.1 and 600 seconds.")
    return value


@dataclass(frozen=True)
class ProviderTimeoutSettings:
    """Connect and individual provider request deadlines, never a scan-wide limit."""

    connection_timeout_seconds: float = 10.0
    request_timeout_seconds: float = 60.0

    def __post_init__(self) -> None:
        for name, value in (
            ("connection_timeout_seconds", self.connection_timeout_seconds),
            ("request_timeout_seconds", self.request_timeout_seconds),
        ):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or not _MIN_TIMEOUT_SECONDS <= value <= _MAX_TIMEOUT_SECONDS
            ):
                raise ValueError(f"{name} must be between 0.1 and 600 seconds.")

    @classmethod
    def from_env(cls) -> ProviderTimeoutSettings:
        return cls(
            connection_timeout_seconds=_timeout_from_env(
                "ZENTRAX_CLOUD_CONNECT_TIMEOUT_SECONDS", 10.0
            ),
            request_timeout_seconds=_timeout_from_env(
                "ZENTRAX_CLOUD_REQUEST_TIMEOUT_SECONDS", 60.0
            ),
        )


def classify_provider_failure(error: BaseException) -> str:
    """Classify provider errors without returning response bodies or messages."""
    pending: list[Any] = [error]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        name = type(current).__name__.lower()
        if "timeout" in name or "deadlineexceeded" in name or "deadline_exceeded" in name:
            return "timeout"
        if any(
            marker in name
            for marker in (
                "accessdenied", "permissiondenied", "permissionerror",
                "unauthorized", "forbidden",
            )
        ):
            return "permission_denied"
        status = getattr(current, "status_code", None)
        response = getattr(current, "response", None)
        if status is None and response is not None:
            status = getattr(response, "status_code", None)
            if status is None and isinstance(response, dict):
                status = response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if status in (401, 403):
            return "permission_denied"
        if isinstance(current, (AttributeError, KeyError, TypeError, ValueError)):
            return "malformed_response"
        pending.extend(
            (
                getattr(current, "__cause__", None),
                getattr(current, "__context__", None),
                getattr(current, "cause", None),
            )
        )
    return "provider_error"


def safe_provider_failure(error: BaseException) -> dict[str, str]:
    """Return stable exception metadata without leaking provider error contents."""
    details = {"error": type(error).__name__}
    category = classify_provider_failure(error)
    if category != "provider_error":
        details["failure_category"] = category
    return details


def aws_client_config(timeouts: ProviderTimeoutSettings) -> Any:
    """Build bounded Botocore settings for discovery and server-side AWS calls."""
    from botocore.config import Config

    return Config(
        connect_timeout=timeouts.connection_timeout_seconds,
        read_timeout=timeouts.request_timeout_seconds,
        retries={"mode": "standard", "total_max_attempts": 3},
    )


def gcp_retry_policy(timeouts: ProviderTimeoutSettings) -> Any:
    """Limit retries for one GCP page to the configured request deadline."""
    from google.api_core.retry import Retry

    return Retry(deadline=timeouts.request_timeout_seconds)
