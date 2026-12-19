"""Explicit provider routing. No automatic fallback that changes data residency."""
from typing import Protocol

class Provider(Protocol):
    def complete(self, messages: list[dict[str, str]]) -> str: ...

class ModelRouter:
    def __init__(self):
        self._providers: dict[str, Provider] = {}

    def register(self, name: str, provider: Provider) -> None:
        if not isinstance(name, str) or not name.strip() or name in self._providers:
            raise ValueError("provider name must be unique and non-empty")
        if not callable(getattr(provider, "complete", None)):
            raise TypeError("provider must implement complete(messages)")
        self._providers[name] = provider

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._providers))

    def complete(self, name: str, messages: list[dict[str, str]]) -> str:
        if name not in self._providers:
            raise LookupError("provider is not registered")
        return self._providers[name].complete(messages)
