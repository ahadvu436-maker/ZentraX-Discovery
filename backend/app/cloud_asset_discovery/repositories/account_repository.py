"""Provider accounts and access grants (required by AccountStore / GrantStore)."""
from __future__ import annotations

import json
import sqlite3

from config.provider_config import CloudProvider
from core.discovery_engine import AccountStore
from integrations.database import Database, from_text, to_text
from models.discovery_error import InvalidRequestError
from models.provider_account import ProviderAccount
from security.grant_validator import AccessGrant, GrantStore


def _account(r: sqlite3.Row) -> ProviderAccount:
    return ProviderAccount(
        r["tenant_id"], r["account_id"], CloudProvider(r["provider"]), r["external_id"],
        r["display_name"], r["credential_ref"], tuple(json.loads(r["regions"])),
        bool(r["enabled"]))


class SqlAccountRepository(AccountStore, GrantStore):
    def __init__(self, database: Database) -> None:
        self._db = database

    async def add(self, account: ProviderAccount) -> None:
        row = (account.tenant_id, account.account_id, account.provider.value,
               account.external_id, account.display_name, account.credential_ref,
               json.dumps(account.regions), int(account.enabled))
        try:
            await self._db.transaction(lambda c: c.execute(
                "INSERT INTO provider_accounts VALUES (?,?,?,?,?,?,?,?)", row))
        except sqlite3.IntegrityError:
            raise InvalidRequestError("This cloud account is already registered") from None

    async def get_account(self, tenant_id: str, account_id: str) -> ProviderAccount | None:
        row = await self._db.transaction(lambda c: c.execute(
            "SELECT * FROM provider_accounts WHERE tenant_id=? AND account_id=?",
            (tenant_id, account_id)).fetchone())
        return _account(row) if row else None

    async def list_accounts(self, tenant_id: str) -> tuple[ProviderAccount, ...]:
        rows = await self._db.transaction(lambda c: c.execute(
            "SELECT * FROM provider_accounts WHERE tenant_id=? ORDER BY account_id",
            (tenant_id,)).fetchall())
        return tuple(_account(r) for r in rows)

    async def save_grant(self, grant: AccessGrant) -> None:
        await self._db.transaction(lambda c: c.execute(
            "INSERT OR REPLACE INTO access_grants VALUES (?,?,?,?,?)",
            (grant.tenant_id, grant.account_id, json.dumps(sorted(grant.permissions)),
             to_text(grant.expires_at), int(grant.revoked))))

    async def get_grant(self, tenant_id: str, account_id: str) -> AccessGrant | None:
        r = await self._db.transaction(lambda c: c.execute(
            "SELECT * FROM access_grants WHERE tenant_id=? AND account_id=?",
            (tenant_id, account_id)).fetchone())
        if r is None:
            return None
        return AccessGrant(tenant_id, account_id, frozenset(json.loads(r["permissions"])),
                           from_text(r["expires_at"]), bool(r["revoked"]))
