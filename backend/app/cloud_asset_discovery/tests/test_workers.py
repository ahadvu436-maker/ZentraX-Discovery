import asyncio
from datetime import timedelta

from integrations.existing_worker import JobMessage
from models.discovery_job import JobStatus
from tests.fakes import ALICE, App
from workers.job_recovery import JobRecovery


def test_scheduler_redispatches_and_duplicate_delivery_is_harmless():
    async def main():
        app = App()
        job = await app.submit(await app.account())
        assert await app.c.scheduler.tick() == 1
        await asyncio.gather(app.work(job), app.work(job))
        done = await app.c.lifecycle.get_job(ALICE, job.job_id)
        assert done.status is JobStatus.SUCCEEDED
        assert await app.c.scheduler.tick() == 0

    asyncio.run(main())


def test_cancel_reaches_a_running_job_through_the_database():
    async def main():
        app = App()
        app.aws.hang = True
        job = await app.submit(await app.account())
        worker = asyncio.create_task(app.work(job))
        while (await app.c.lifecycle.get_job(ALICE, job.job_id)).status is JobStatus.PENDING:
            await asyncio.sleep(0.01)
        await app.c.lifecycle.cancel(ALICE, job.job_id)
        await asyncio.wait_for(worker, 2)
        done = await app.c.lifecycle.get_job(ALICE, job.job_id)
        assert done.status is JobStatus.CANCELLED

    asyncio.run(main())


def test_recovery_fails_stale_job_and_retries_only_once():
    async def main():
        app = App()
        job = await app.submit(await app.account())
        jobs = app.c.recovery._jobs
        recovery = JobRecovery(jobs, app.c.lifecycle, stale_after_seconds=-1)

        async def crash(target):  # claimed, then the worker disappears
            await jobs.compare_and_set(JobStatus.PENDING, target.transition(JobStatus.RUNNING))

        await crash(job)
        assert await recovery.tick() == 1
        (retry,) = await jobs.pending_jobs()
        assert retry.idempotency_key == f"recovery:{job.job_id}"
        await crash(retry)
        assert await recovery.tick() == 1
        assert not await jobs.pending_jobs()

    asyncio.run(main())


def test_healthy_job_is_not_recovered():
    async def main():
        app = App()
        job = await app.submit(await app.account())
        jobs = app.c.recovery._jobs
        await jobs.compare_and_set(JobStatus.PENDING, job.transition(JobStatus.RUNNING))
        assert await app.c.recovery.tick() == 0

    asyncio.run(main())
