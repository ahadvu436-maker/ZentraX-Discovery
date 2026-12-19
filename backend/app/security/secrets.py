"""Environment-backed secret provider for local development.

Production should replace this adapter with a managed secret manager (for
example AWS Secrets Manager, Azure Key Vault or GCP Secret Manager).
"""
from __future__ import annotations
import os
import re

_SECRET_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,127}$")

class SecretNotFoundError(Exception):
    pass

class EnvironmentSecretProvider:
    """Resolve named secrets from environment variables without logging values."""
    def get(self, name: str) -> str:
        if not isinstance(name, str) or not _SECRET_NAME.fullmatch(name):
            raise ValueError("Secret name must be a valid uppercase environment variable")
        value = os.getenv(name)
        if not value:
            raise SecretNotFoundError(f"Required secret is not configured: {name}")
        return value
