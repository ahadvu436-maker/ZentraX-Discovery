"""Tenant-bound AWS role assumption using a managed server-side secret.

The client supplies only an opaque credential reference. Role ARNs and external-ID
secret ARNs are operator-managed configuration; no cloud secret is accepted over HTTP.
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

_ROLE_ARN = re.compile(r"^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$")
_SECRET_ARN = re.compile(
    r"^arn:aws:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}$"
)


class ServerSideCloudCredentialResolver(CloudCredentialResolver):
    """Resolve AWS credentials through Secrets Manager + STS AssumeRole.

    ZENTRAX_CLOUD_IDENTITY_BINDINGS is a JSON array with entries containing
    tenant_id, provider, credential_reference, role_arn, and
    external_id_secret_arn. The ZentraX workload identity needs narrowly scoped
    secretsmanager:GetSecretValue permission for the configured external-ID secret.
    Azure/GCP are rejected until their tenant-isolated adapters are reviewed.
    """

    def __init__(self, *, session_factory: Any | None = None) -> None:
        self._session_factory = session_factory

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
        secret_arn = binding.get("external_id_secret_arn")
        if not isinstance(role_arn, str) or not _ROLE_ARN.fullmatch(role_arn):
            raise CloudAuthorizationError("The configured AWS role ARN is invalid.")
        if not isinstance(secret_arn, str) or not _SECRET_ARN.fullmatch(secret_arn):
            raise CloudAuthorizationError("The AWS external-ID secret ARN is invalid.")

        session_factory = self._session_factory_or_default()
        try:
            source_session = session_factory()
            secret_response = source_session.client("secretsmanager").get_secret_value(
                SecretId=secret_arn, VersionStage="AWSCURRENT"
            )
            external_id = secret_response.get("SecretString")
            if not isinstance(external_id, str) or not external_id:
                raise ValueError("The configured external-ID secret has no string value.")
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
                "The configured AWS role could not be assumed using the managed secret."
            ) from exc

        return ResolvedCloudCredential(session=assumed_session)
