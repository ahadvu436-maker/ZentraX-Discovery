"""Cross-account AssumeRole. The secret holds role_arn and external_id, never long-lived keys."""
from __future__ import annotations

import asyncio
import re
from datetime import datetime
from typing import Mapping, Protocol

from models.discovery_error import CredentialError
from models.provider_account import ProviderAccount
from providers.common.secrets import SecretResolver, require_fields
from security.credential_manager import Credential, CredentialProvider


class StsClient(Protocol):
    async def assume_role(self, role_arn: str, external_id: str,
                          session_name: str) -> Mapping[str, object]:
        """Returns the STS `Credentials` mapping."""
        ...


class Boto3StsClient:
    """Uses the platform's own identity (instance/task role)."""

    async def assume_role(self, role_arn: str, external_id: str,
                          session_name: str) -> Mapping[str, object]:
        def invoke() -> Mapping[str, object]:
            import boto3
            sts = boto3.session.Session().client("sts")
            response = sts.assume_role(RoleArn=role_arn, ExternalId=external_id,
                                       RoleSessionName=session_name, DurationSeconds=3600)
            credentials: Mapping[str, object] = response["Credentials"]
            return credentials

        try:
            return await asyncio.to_thread(invoke)
        except Exception as exc:
            raise CredentialError("AssumeRole failed",
                                  details={"exception_type": type(exc).__name__}) from None


class AwsCredentialProvider(CredentialProvider):
    def __init__(self, secrets: SecretResolver, sts: StsClient) -> None:
        self._secrets = secrets
        self._sts = sts

    async def fetch(self, account: ProviderAccount) -> Credential:
        secret = await self._secrets.resolve(account.credential_ref)
        role_arn, external_id = require_fields(secret, "role_arn", "external_id")
        match = re.fullmatch(r"arn:aws:iam::(\d{12}):role/[\w+=,.@/-]+", role_arn)
        if not match or match.group(1) != account.external_id:
            raise CredentialError("Role does not belong to the registered AWS account")
        data = await self._sts.assume_role(
            role_arn, external_id, f"cad-{account.account_id}"[:64])
        expires = data.get("Expiration")
        keys = ("AccessKeyId", "SecretAccessKey", "SessionToken")
        if not isinstance(expires, datetime) or not all(data.get(k) for k in keys):
            raise CredentialError("STS returned an incomplete credential")
        return Credential(account.tenant_id, account.account_id, {
            "access_key_id": str(data["AccessKeyId"]),
            "secret_access_key": str(data["SecretAccessKey"]),
            "session_token": str(data["SessionToken"])}, expires)
