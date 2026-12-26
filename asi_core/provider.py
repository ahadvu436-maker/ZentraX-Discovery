"""ASI:One-compatible chat provider using the documented OpenAI-compatible API."""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class ProviderError(RuntimeError):
    """Safe, credential-free provider error."""


@dataclass(frozen=True)
class ProviderConfig:
    api_key: str
    model: str = "asi1"
    base_url: str = "https://api.asi1.ai/v1"
    timeout_seconds: float = 45.0
    max_output_tokens: int = 1200

    @classmethod
    def from_env(cls, *, tier: str = "standard") -> "ProviderConfig":
        key = os.getenv("ASI_ONE_API_KEY", "").strip()
        if not key:
            raise ProviderError("ASI_ONE_API_KEY is not configured")
        if tier not in {"fast", "standard", "deep"}:
            raise ProviderError("model tier must be fast, standard, or deep")
        defaults = {"fast": "asi1-mini", "standard": "asi1", "deep": "asi1-ultra"}
        env_keys = {
            "fast": "ASI_ONE_MODEL_FAST",
            "standard": "ASI_ONE_MODEL",
            "deep": "ASI_ONE_MODEL_DEEP",
        }
        model = os.getenv(env_keys[tier], defaults[tier]).strip()
        if model not in {"asi1", "asi1-mini", "asi1-ultra"}:
            raise ProviderError("Configured ASI:One model is not in the approved model allowlist")
        try:
            output_tokens = int(os.getenv("ASI_ONE_MAX_OUTPUT_TOKENS", "1200"))
        except ValueError as exc:
            raise ProviderError("ASI_ONE_MAX_OUTPUT_TOKENS must be an integer") from exc
        if not 128 <= output_tokens <= 2000:
            raise ProviderError("ASI_ONE_MAX_OUTPUT_TOKENS must be between 128 and 2000")
        return cls(api_key=key, model=model, timeout_seconds=cls._bounded_timeout(), max_output_tokens=output_tokens)

    @staticmethod
    def _bounded_timeout() -> float:
        try:
            timeout = float(os.getenv("ASI_ONE_TIMEOUT_SECONDS", "45"))
        except ValueError as exc:
            raise ProviderError("ASI_ONE_TIMEOUT_SECONDS must be numeric") from exc
        if not 5 <= timeout <= 90:
            raise ProviderError("ASI_ONE_TIMEOUT_SECONDS must be between 5 and 90")
        return timeout


class ProviderCircuitBreaker:
    """Thread-safe per-process breaker with a single half-open probe."""

    def __init__(self, *, failure_threshold: int = 5, reset_timeout_seconds: float = 30.0):
        if failure_threshold < 1 or reset_timeout_seconds <= 0:
            raise ValueError("circuit breaker limits must be positive")
        self._threshold = failure_threshold
        self._reset_timeout = reset_timeout_seconds
        self._lock = threading.Lock()
        self._failures = 0
        self._opened_until = 0.0
        self._state = "closed"
        self._probe_in_flight = False

    def before_call(self) -> None:
        now = time.monotonic()
        with self._lock:
            if self._state == "open":
                if now < self._opened_until:
                    raise ProviderError("ASI:One circuit breaker is open; retry later")
                self._state = "half_open"
                self._probe_in_flight = True
                return
            if self._state == "half_open":
                if self._probe_in_flight:
                    raise ProviderError("ASI:One recovery probe is already in progress")
                self._probe_in_flight = True

    def record_success(self) -> None:
        with self._lock:
            self._state = "closed"
            self._failures = 0
            self._opened_until = 0.0
            self._probe_in_flight = False

    def record_failure(self) -> None:
        now = time.monotonic()
        with self._lock:
            self._probe_in_flight = False
            self._failures += 1
            if self._state == "half_open" or self._failures >= self._threshold:
                self._state = "open"
                self._opened_until = now + self._reset_timeout

    def snapshot(self) -> dict[str, int | str]:
        with self._lock:
            return {
                "state": self._state,
                "consecutive_failures": self._failures,
                "retry_after_seconds": max(0, int(self._opened_until - time.monotonic())),
            }


_CIRCUIT_BREAKERS: dict[tuple[str, str], ProviderCircuitBreaker] = {}
_CIRCUIT_BREAKERS_LOCK = threading.Lock()


def _shared_circuit(config: ProviderConfig) -> ProviderCircuitBreaker:
    key = (config.base_url.rstrip("/"), config.model)
    with _CIRCUIT_BREAKERS_LOCK:
        breaker = _CIRCUIT_BREAKERS.get(key)
        if breaker is None:
            breaker = ProviderCircuitBreaker()
            _CIRCUIT_BREAKERS[key] = breaker
        return breaker


class ASIOneProvider:
    """Thin provider adapter. It never executes model-requested tools."""

    def __init__(self, config: ProviderConfig):
        self._config = config
        self._circuit = _shared_circuit(config)

    def complete(self, messages: list[dict[str, str]]) -> str:
        if not messages or len(messages) > 40:
            raise ValueError("messages must contain between 1 and 40 items")
        for item in messages:
            if set(item) != {"role", "content"} or item["role"] not in {"system", "user", "assistant"}:
                raise ValueError("unsupported message shape")
            if not isinstance(item["content"], str) or len(item["content"]) > 20000:
                raise ValueError("message content is invalid or too long")

        self._circuit.before_call()
        try:
            answer = self._complete_request(messages)
        except ProviderError:
            self._circuit.record_failure()
            raise
        self._circuit.record_success()
        return answer

    def _complete_request(self, messages: list[dict[str, str]]) -> str:
        payload = json.dumps({
            "model": self._config.model,
            "messages": messages,
            "stream": False,
            "max_tokens": self._config.max_output_tokens,
        }).encode("utf-8")
        request = Request(
            self._config.base_url.rstrip("/") + "/chat/completions",
            data=payload,
            headers={
                "Authorization": "Bearer " + self._config.api_key,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=self._config.timeout_seconds) as response:
                result = json.loads(response.read(2_000_001).decode("utf-8"))
        except HTTPError as exc:
            raise ProviderError(f"ASI:One request failed with HTTP {exc.code}") from None
        except (URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError):
            raise ProviderError("ASI:One is unavailable or returned an invalid response") from None
        except OSError:
            raise ProviderError("ASI:One is unavailable or returned an invalid response") from None

        try:
            answer = result["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise ProviderError("ASI:One response did not contain an assistant message") from None
        if not isinstance(answer, str) or not answer.strip():
            raise ProviderError("ASI:One returned an empty assistant message")
        if len(answer) > 20000:
            raise ProviderError("ASI:One response exceeded the configured response bound")
        return answer
