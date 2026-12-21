"""Fail-closed authorization and credential contracts for cloud discovery.

Grants must be loaded from a trusted server-side authorization store. This module
validates them before any provider SDK is called. It never accepts raw credentials.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from uuid import UUID
from typing import Any, Protocol


class CloudAuthorizationError(PermissionError):
    """Raised when an explicit customer authorization is absent or invalid."""


@dataclass(frozen=True)
class CloudAuthorizationGrant:
    grant_id: str
    tenant_id: str
    authorization_reference: str
    provider: str
    credential_reference: str
    approved_by: str
    approved_at: datetime
    expires_at: datetime
    account_id: str | None = None
    regions: tuple[str, ...] = ()
    subscription_ids: tuple[str, ...] = ()
    project_ids: tuple[str, ...] = ()
    allowed_actions: tuple[str, ...] = ("inventory.read",)

    def validate(self, *, now: datetime | None = None) -> None:
        required = (
            self.grant_id, self.tenant_id, self.authorization_reference,
            self.credential_reference, self.approved_by,
        )
        if any(not isinstance(value, str) or not value.strip() for value in required):
            raise CloudAuthorizationError("A complete customer authorization grant is required.")
        if self.provider not in {"aws", "azure", "gcp"}:
            raise CloudAuthorizationError("The authorization grant has an unsupported provider.")
        if self.approved_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise CloudAuthorizationError("Authorization timestamps must include a timezone.")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise CloudAuthorizationError("Authorization validation time must include a timezone.")
        if self.approved_at > current or self.expires_at <= current:
            raise CloudAuthorizationError("The customer authorization grant is not currently valid.")
        if tuple(self.allowed_actions) != ("inventory.read",):
            raise CloudAuthorizationError("Cloud discovery grants must authorize read-only inventory only.")

        if self.provider == "aws":
            if (not self.account_id or len(self.account_id) != 12
                    or not self.account_id.isascii() or not self.account_id.isdigit()
                    or not self.regions or len(self.regions) > 20
                    or len(set(self.regions)) != len(self.regions)
                    or any(
                        not isinstance(region, str)
                        or not re.fullmatch(r"[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+", region)
                        for region in self.regions
                    )
                    or self.subscription_ids or self.project_ids):
                raise CloudAuthorizationError("The AWS grant scope is invalid.")
        elif self.provider == "azure":
            if (self.account_id is not None or self.regions or self.project_ids
                    or not self.subscription_ids or len(self.subscription_ids) > 100
                    or len(set(self.subscription_ids)) != len(self.subscription_ids)):
                raise CloudAuthorizationError("The Azure grant scope is invalid.")
            try:
                for subscription_id in self.subscription_ids:
                    UUID(subscription_id)
            except (ValueError, TypeError, AttributeError):
                raise CloudAuthorizationError("The Azure grant scope contains an invalid subscription UUID.") from None
        elif self.provider == "gcp":
            if (self.account_id is not None or self.regions or self.subscription_ids
                    or not self.project_ids or len(self.project_ids) > 100
                    or len(set(self.project_ids)) != len(self.project_ids)
                    or any(
                        not isinstance(project, str)
                        or not re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project)
                        for project in self.project_ids
                    )):
                raise CloudAuthorizationError("The GCP grant scope is invalid.")


@dataclass(frozen=True)
class ResolvedCloudCredential:
    """Provider SDK objects resolved by the server from an opaque reference."""
    session: Any | None = None
    credential: Any | None = None
    client: Any | None = None


class CloudCredentialResolver(Protocol):
    def resolve(
        self, *, tenant_id: str, provider: str, credential_reference: str
    ) -> ResolvedCloudCredential:
        """Resolve a tenant-bound opaque reference; never accept client-supplied secrets."""
        ...


def validate_requested_scope(
    grant: CloudAuthorizationGrant,
    *,
    provider: str,
    account_id: str | None,
    regions: tuple[str, ...],
    subscription_ids: tuple[str, ...],
    project_ids: tuple[str, ...],
) -> None:
    grant.validate()
    if grant.provider != provider:
        raise CloudAuthorizationError("The requested provider is outside the approved authorization.")
    if provider == "aws":
        matches = account_id == grant.account_id and tuple(regions) == tuple(grant.regions)
    elif provider == "azure":
        matches = (account_id is None and not regions
                   and tuple(subscription_ids) == tuple(grant.subscription_ids))
    else:
        matches = (account_id is None and not regions
                   and tuple(project_ids) == tuple(grant.project_ids))
    if not matches:
        raise CloudAuthorizationError("The requested discovery scope does not exactly match the approved scope.")
