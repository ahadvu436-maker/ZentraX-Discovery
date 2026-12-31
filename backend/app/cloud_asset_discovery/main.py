"""`uvicorn main:app` - API plus in-process worker, scheduler and recovery.

Authentication and secrets fail closed until you replace the two adapters below."""
from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI

from api.routes import create_app
from bootstrap import build_container
from integrations.database import Database
from integrations.existing_backend import StaticIdentityProvider, UnconfiguredSecretResolver

container = build_container(
    database=Database(os.environ.get("CAD_DATABASE_PATH", "cad.sqlite3")),
    identity=StaticIdentityProvider({}),  # replace with your auth adapter
    secrets=UnconfiguredSecretResolver())  # replace with your vault adapter
app = create_app(container)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    tasks = [asyncio.create_task(job) for job in (
        container.worker.run_forever(), container.scheduler.run_forever(),
        container.recovery.run_forever())]
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        container.database.close()


app.router.lifespan_context = lifespan
