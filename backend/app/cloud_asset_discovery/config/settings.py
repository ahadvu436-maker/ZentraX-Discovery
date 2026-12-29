"""Runtime settings loaded from environment variables."""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from typing import Mapping

from ..models.discovery_error import ConfigurationError


@dataclass(frozen=True, slots=True)
class Settings:
    environment: str = "development"
    max_concurrent_scans: int = 16
    retry_max_attempts: int = 4
    retry_base_delay_seconds: float = 0.5
    retry_max_delay_seconds: float = 30.0
    credential_refresh_margin_seconds: int = 300
    max_pages_per_listing: int = 10_000

    def __post_init__(self) -> None:
        if min(self.max_concurrent_scans, self.retry_max_attempts, self.max_pages_per_listing) < 1:
            raise ConfigurationError("Concurrency, attempts and page limits must be >= 1")
        if not 0 <= self.retry_base_delay_seconds <= self.retry_max_delay_seconds:
            raise ConfigurationError("Retry delays are inconsistent")
        if self.credential_refresh_margin_seconds < 0:
            raise ConfigurationError("Refresh margin cannot be negative")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        source = os.environ if env is None else env
        try:
            return cls(
                environment=source.get("CAD_ENVIRONMENT", "development"),
                max_concurrent_scans=int(source.get("CAD_MAX_CONCURRENT_SCANS", "16")),
                retry_max_attempts=int(source.get("CAD_RETRY_MAX_ATTEMPTS", "4")),
                retry_base_delay_seconds=float(source.get("CAD_RETRY_BASE_DELAY", "0.5")),
                retry_max_delay_seconds=float(source.get("CAD_RETRY_MAX_DELAY", "30")),
                credential_refresh_margin_seconds=int(source.get("CAD_CREDENTIAL_REFRESH_MARGIN", "300")),
                max_pages_per_listing=int(source.get("CAD_MAX_PAGES", "10000")),
            )
        except ValueError as exc:
            raise ConfigurationError("Invalid numeric environment setting") from exc


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings.from_env()
