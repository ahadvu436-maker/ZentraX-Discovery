import asyncio

import pytest

from models.discovery_error import InvalidRequestError, NotFoundError, TenantIsolationError
from schemas.provider_schema import ProviderAccountCreate
from tests.fakes import ALICE, BOB, App


def test_no_service_crosses_tenants():
    async def main():
        app = App()
        account = await app.account()
        job = await app.submit(account)
        await app.work(job)
        asset = (await app.c.assets.search(ALICE)).items[0]
        aid = account.account_id
        for call in (
            app.c.providers.get(BOB, aid), app.c.providers.grant(BOB, aid),
            app.c.providers.revoke(BOB, aid), app.submit(account, context=BOB),
            app.c.lifecycle.get_job(BOB, job.job_id), app.c.lifecycle.cancel(BOB, job.job_id),
            app.c.discovery.result(BOB, job.job_id), app.c.assets.get(BOB, asset.asset_id),
            app.c.assets.relationships(BOB, asset.asset_id),
            app.c.assets.history(BOB, asset.asset_id),
        ):
            with pytest.raises(NotFoundError):
                await call
        assert not (await app.c.assets.search(BOB)).items
        assert (await app.c.inventory.summary(BOB)).total == 0
        assert not await app.c.providers.list(BOB)
        with pytest.raises(TenantIsolationError):
            await app.c.assets._assets.upsert_assets("t2", [asset])

    asyncio.run(main())


def test_secret_reference_must_belong_to_tenant():
    async def main():
        app = App()
        with pytest.raises(InvalidRequestError):
            await app.c.providers.create(BOB, ProviderAccountCreate(
                provider="aws", external_id="123456789012", display_name="x",
                credential_ref="vault://t1/aws"))

    asyncio.run(main())
