"""Tenant-bound AWS role assumption using server-side workload identity.

The client supplies only an opaque credential reference. Role ARNs and external-ID
secret names are configured by the operator; no cloud secret is accepted over HTTP.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any

from backend.app.cloud_authorization import (
    CloudAuthorizationError,
    CloudCredentialResolver,
    ResolvedCloudCredential,
)
from backend.app.security.secrets import EnvironmentSecretProvider, SecretNotFoundError

_ROLE_ARN = re.compile(r"^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$")
_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,127}$")


class ServerSideCloudCredentialResolver(CloudCredentialResolver):
    """Resolve AWS credentials by assuming a configured customer role.

    ZENTRAX_CLOUD_IDENTITY_BINDINGS is a JSON array with entries containing
    tenant_id, provider, credential_reference, role_arn, and external_id_env.
    The external ID value is read only from the server environment/secret injection.
    Azure/GCP are deliberately rejected until their tenant-isolated workload
    identity adapters are configured and reviewed.
    """

    def __init__(self, *, session_factory: Any | None = None,
                 secret_provider: EnvironmentSecretProvider | None = None) -> None:
        self._session_factory = session_factory
        self._secret_provider = secret_provider or EnvironmentSecretProvider()

    def _session_factory_or_default(self):
        if self._session_factory is not None:
            return self._session_factory
        try:
            import boto3
        except ImportError as exc:
            raise CloudAuthorizationError(
                "AWS SDK support is not installed on this server."
            ) from exc
        return boto3.Session

    def resolve(self, *, tenant_id: str, provider: str,
                credential_reference: str) -> ResolvedCloudCredential:
        if provider != "aws":
            raise CloudAuthorizationError(
                "This deployment has no approved tenant-isolated credential adapter for this provider."
            )
        raw = os.getenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", "")
        try:
            bindings = json.loads(raw)
        except (TypeError, json.JSONDecodeError) as exc:
            raise CloudAuthorizationError(
                "Server-side cloud identity bindings are not configured correctly."
            ) from exc
        if not isinstance(bindings, list):
            raise CloudAuthorizationError("Server-side cloud identity bindings must be a list.")

        matches = [
            item for item in bindings
            if isinstance(item, dict)
            and item.get("tenant_id") == tenant_id
            and item.get("provider") == provider
            and item.get("credential_reference") == credential_reference
        ]
        if len(matches) != 1:
            raise CloudAuthorizationError(
                "No unique server-side cloud identity is configured for this tenant grant."
            )
        binding = matches[0]
        role_arn = binding.get("role_arn")
        external_id_env = binding.get("external_id_env")
        if not isinstance(role_arn, str) or not _ROLE_ARN.fullmatch(role_arn):
            raise CloudAuthorizationError("The configured AWS role ARN is invalid.")
        if not isinstance(external_id_env, str) or not _ENV_NAME.fullmatch(external_id_env):
            raise CloudAuthorizationError("The AWS external-ID secret reference is invalid.")

        try:
            external_id = self._secret_provider.get(external_id_env)
        except (SecretNotFoundError, ValueError) as exc:
            raise CloudAuthorizationError(
                "The server-side AWS external-ID secret is unavailable."
            ) from exc

        session_factory = self._session_factory_or_default()
        try:
            source_session = session_factory()
            response = source_session.client("sts").assume_role(
                RoleArn=role_arn,
                RoleSessionName="ZentraXDiscoveryReadOnly",
                ExternalId=external_id,
                DurationSeconds=900,
            )
            credentials = response["Credentials"]
            assumed_session = session_factory(
                aws_access_key_id=credentials["AccessKeyId"],
                aws_secret_access_key=credentials["SecretAccessKey"],
                aws_session_token=credentials["SessionToken"],
            )
        except Exception as exc:
            # Do not expose provider error strings, request IDs or credential material.
            raise CloudAuthorizationError(
                "The configured AWS role could not be assumed."
            ) from exc

        return ResolvedCloudCredential(session=assumed_session)
