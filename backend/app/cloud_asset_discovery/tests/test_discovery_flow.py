import asyncio

import pytest

from config.provider_config import CloudProvider
from models.discovery_error import ErrorCode, ProviderError
from models.discovery_job import JobStatus
from tests.fakes import ALICE, SUB, App


@pytest.mark.parametrize("provider,external,count", [
    (CloudProvider.AWS, "123456789012", 2),
    (CloudProvider.AZURE, SUB, 1),
    (CloudProvider.GCP, "my-project", 1),
])
def test_submit_scan_persist(provider, external, count):
    async def main():
        app = App()
        job = await app.submit(await app.account(provider=provider, external_id=external))
        await app.work(job)
        done = await app.c.lifecycle.get_job(ALICE, job.job_id)
        assert (done.status, done.asset_count) == (JobStatus.SUCCEEDED, count)
        assert (await app.c.inventory.summary(ALICE)).total == count

    asyncio.run(main())


def test_partial_failure_is_stored():
    async def main():
        app = App()
        app.aws.fail = ProviderError("Provider denied access")
        job = await app.submit(await app.account())
        await app.work(job)
        assert (await app.c.lifecycle.get_job(ALICE, job.job_id)).status is JobStatus.PARTIAL
        stored = await app.c.discovery.result(ALICE, job.job_id)
        assert [e.code for e in stored.errors] == [ErrorCode.PROVIDER]

    asyncio.run(main())


def test_revoked_grant_fails_a_queued_job():
    async def main():
        app = App()
        account = await app.account()
        job = await app.submit(account)
        await app.c.providers.revoke(ALICE, account.account_id)
        await app.work(job)
        assert (await app.c.lifecycle.get_job(ALICE, job.job_id)).status is JobStatus.FAILED
        assert (await app.c.inventory.summary(ALICE)).total == 0

    asyncio.run(main())
