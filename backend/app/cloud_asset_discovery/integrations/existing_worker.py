"""Seam to the host's job queue. Delivery may be at-least-once: execution is claim-based."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class JobMessage:
    tenant_id: str
    job_id: str


class TaskQueue(Protocol):
    async def enqueue(self, message: JobMessage) -> None: ...
    async def receive(self) -> JobMessage: ...


class InMemoryTaskQueue:
    """Single process only."""

    def __init__(self) -> None:
        self._queue: asyncio.Queue[JobMessage] = asyncio.Queue()
        self._waiting: set[JobMessage] = set()

    async def enqueue(self, message: JobMessage) -> None:
        if message not in self._waiting:
            self._waiting.add(message)
            self._queue.put_nowait(message)

    async def receive(self) -> JobMessage:
        message = await self._queue.get()
        self._waiting.discard(message)
        return message

    def size(self) -> int:
        return self._queue.qsize()
