"""ASI:One-compatible chat provider using the documented OpenAI-compatible API."""
from __future__ import annotations

import json
import os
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


class ASIOneProvider:
    """Thin provider adapter. It never executes model-requested tools."""

    def __init__(self, config: ProviderConfig):
        self._config = config

    def complete(self, messages: list[dict[str, str]]) -> str:
        if not messages or len(messages) > 40:
            raise ValueError("messages must contain between 1 and 40 items")
        for item in messages:
            if set(item) != {"role", "content"} or item["role"] not in {"system", "user", "assistant"}:
                raise ValueError("unsupported message shape")
            if not isinstance(item["content"], str) or len(item["content"]) > 20000:
                raise ValueError("message content is invalid or too long")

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
