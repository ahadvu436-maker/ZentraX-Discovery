from __future__ import annotations

from dataclasses import dataclass
from typing import AsyncIterator, Awaitable, Callable, Generic, TypeVar

from ..models.discovery_error import ProviderError

T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class Page(Generic[T]):
    items: tuple[T, ...]
    next_token: str | None = None


async def paginate(fetch: Callable[[str | None], Awaitable[Page[T]]],
                   *, max_pages: int = 10_000) -> AsyncIterator[T]:
    """Yield all items; fail loudly on token loops or the page limit."""
    token: str | None = None
    seen: set[str] = set()
    for _ in range(max_pages):
        page = await fetch(token)
        for item in page.items:
            yield item
        token = page.next_token
        if not token:
            return
        if token in seen:
            raise ProviderError("Pagination token repeated")
        seen.add(token)
    raise ProviderError("Pagination page limit exceeded")
