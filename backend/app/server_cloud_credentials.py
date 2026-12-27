"""Tenant-bound cloud credentials resolved from AWS Secrets Manager.

The caller supplies only an opaque credential reference. All secret ARNs and
identity bindings are operator-managed; no cloud secret is accepted over HTTP.
Azure service-principal secrets and GCP service-account JSON are stored in
Secrets Manager and resolved per job. AWS uses STS AssumeRole with an external ID.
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
from connectors.provider_timeouts import (
    ProviderTimeoutSettings,
    aws_client_config,
)

_ROLE_ARN = re.compile(r"^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$")
_SECRET_ARN = re.compile(
    r"^arn:aws:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}$"
)


class ServerSideCloudCredentialResolver(CloudCredentialResolver):
    """Resolve AWS, Azure and GCP identities from tenant-bound server bindings.

    ZENTRAX_CLOUD_IDENTITY_BINDINGS is a JSON array. Every entry must contain
    tenant_id, provider and credential_reference. AWS entries additionally
    require role_arn and external_id_secret_arn; Azure entries require
    azure_tenant_id, azure_client_id and client_secret_arn; GCP entries require
    service_account_secret_arn. The workload identity needs least-privilege
    secretsmanager:GetSecretValue for only these configured secret ARNs.
    """

    def __init__(
        self,
        *,
        session_factory: Any | None = None,
        timeouts: ProviderTimeoutSettings | None = None,
    ) -> None:
        self._session_factory = session_factory
        self.timeouts = timeouts or ProviderTimeoutSettings.from_env()

    def _session_factory_or_default(self):
        if self._session_factory is not None:
            return self._session_factory
        try:
            import boto3
        except ImportError as exc:
            raise CloudAuthorizationError("AWS SDK support is not installed on this server.") from exc
        return boto3.Session

    def _bindings(self, tenant_id: str, provider: str, credential_reference: str) -> dict[str, Any]:
        raw = os.getenv("ZENTRAX_CLOUD_IDENTITY_BINDINGS", "")
        try:
            bindings = json.loads(raw)
        except (TypeError, json.JSONDecodeError) as exc:
            raise CloudAuthorizationError("Server-side cloud identity bindings are not configured correctly.") from exc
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
            raise CloudAuthorizationError("No unique server-side cloud identity is configured for this tenant grant.")
        return matches[0]

    @staticmethod
    def _secret_string(response: dict[str, Any], provider: str) -> str:
        value = response.get("SecretString")
        if not isinstance(value, str) or not value:
            raise CloudAuthorizationError(f"The managed {provider} secret has no string value.")
        return value

    def _get_secret(self, session: Any, secret_arn: Any, provider: str) -> str:
        if not isinstance(secret_arn, str) or not _SECRET_ARN.fullmatch(secret_arn):
            raise CloudAuthorizationError(f"The configured {provider} secret ARN is invalid.")
        try:
            response = session.client(
                "secretsmanager",
                config=aws_client_config(self.timeouts),
            ).get_secret_value(
                SecretId=secret_arn, VersionStage="AWSCURRENT"
            )
            return self._secret_string(response, provider)
        except CloudAuthorizationError:
            raise
        except Exception as exc:
            raise CloudAuthorizationError(f"The configured {provider} secret could not be retrieved.") from exc

    def resolve(self, *, tenant_id: str, provider: str, credential_reference: str) -> ResolvedCloudCredential:
        if provider not in {"aws", "azure", "gcp"}:
            raise CloudAuthorizationError("Unsupported cloud provider.")
        binding = self._bindings(tenant_id, provider, credential_reference)
        session_factory = self._session_factory_or_default()
        try:
            source_session = session_factory()
        except Exception as exc:
            raise CloudAuthorizationError("The ZentraX workload identity could not be initialized.") from exc

        if provider == "aws":
            role_arn = binding.get("role_arn")
            if not isinstance(role_arn, str) or not _ROLE_ARN.fullmatch(role_arn):
                raise CloudAuthorizationError("The configured AWS role ARN is invalid.")
            external_id = self._get_secret(source_session, binding.get("external_id_secret_arn"), "AWS external-ID")
            try:
                response = source_session.client(
                    "sts",
                    config=aws_client_config(self.timeouts),
                ).assume_role(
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
                raise CloudAuthorizationError("The configured AWS role could not be assumed using the managed secret.") from exc
            return ResolvedCloudCredential(session=assumed_session)

        if provider == "azure":
            azure_tenant = binding.get("azure_tenant_id")
            client_id = binding.get("azure_client_id")
            if not isinstance(azure_tenant, str) or not azure_tenant or not isinstance(client_id, str) or not client_id:
                raise CloudAuthorizationError("The configured Azure service-principal identity is invalid.")
            client_secret = self._get_secret(source_session, binding.get("client_secret_arn"), "Azure client")
            try:
                from azure.identity import ClientSecretCredential
                credential = ClientSecretCredential(
                    tenant_id=azure_tenant, client_id=client_id, client_secret=client_secret
                )
            except Exception as exc:
                raise CloudAuthorizationError("The configured Azure service-principal credential could not be initialized.") from exc
            return ResolvedCloudCredential(credential=credential)

        service_account_json = self._get_secret(
            source_session, binding.get("service_account_secret_arn"), "GCP service-account"
        )
        try:
            info = json.loads(service_account_json)
            if not isinstance(info, dict) or info.get("type") != "service_account":
                raise ValueError("Invalid service-account document")
            from google.oauth2 import service_account
            from google.cloud import asset_v1
            credential = service_account.Credentials.from_service_account_info(
                info, scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"]
            )
            client = asset_v1.AssetServiceClient(credentials=credential)
        except Exception as exc:
            raise CloudAuthorizationError("The configured GCP service-account identity could not be initialized.") from exc
        return ResolvedCloudCredential(credential=credential, client=client)
