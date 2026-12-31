import asyncio
from dataclasses import replace
from datetime import timedelta

from tests.fakes import ALICE, App


def test_rescanning_updates_in_place():
    async def main():
        app = App()
        account = await app.account()
        types = ("aws.ec2.instance", "aws.ec2.vpc")
        await app.work(await app.submit(account, types=types))
        first = (await app.c.assets.search(ALICE, resource_type="aws.ec2.instance")).items[0]
        app.aws.name = "renamed"
        await app.work(await app.submit(account, types=types))
        page = await app.c.assets.search(ALICE)
        second = await app.c.assets.get(ALICE, first.asset_id)
        assert len(page.items) == 2 and second.name == "renamed"
        assert second.first_seen_at == first.first_seen_at
        assert second.last_seen_at > first.last_seen_at
        assert len(await app.c.assets.relationships(ALICE, first.asset_id)) == 1
        assert len(await app.c.assets.history(ALICE, first.asset_id)) == 2

        # A late, older result must not overwrite newer data.
        stale = replace(first, name="old",
                        last_seen_at=first.last_seen_at - timedelta(days=1))
        await app.c.assets._assets.upsert_assets("t1", [stale])
        assert (await app.c.assets.get(ALICE, first.asset_id)).name == "renamed"

    asyncio.run(main())


def test_same_idempotency_key_creates_one_job():
    async def main():
        app = App()
        account = await app.account()
        a, b = await asyncio.gather(app.submit(account, key="same-key-1"),
                                    app.submit(account, key="same-key-1"))
        assert a.job_id == b.job_id

    asyncio.run(main())
