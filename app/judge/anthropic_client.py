"""Adapter for Claude models via the official ``anthropic`` SDK.

Where this sits in the pipeline: an LLMClient adapter. Uses Claude's
structured outputs (``output_config.format``) so the reply is valid JSON for
our schema.

Server-side refusal fallbacks are turned on for the models that support them:
if the model declines (its safety classifiers can be triggered by phishing
content), the API retries on another model inside the same call instead of
failing the analysis.
"""

import time
from typing import Any

from app.judge.client import LLMClient, LLMError, LLMResult

# Models that accept fallbacks="default" (server-side refusal fallback).
_FALLBACK_MODELS = {"claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"}
_FALLBACK_BETA = "server-side-fallback-2026-07-01"


class AnthropicLLMClient(LLMClient):
    """Calls the Messages API with a JSON-schema output format."""

    provider = "anthropic"

    def __init__(self, model: str, api_key: str | None = None, timeout_seconds: float = 300.0) -> None:
        """Create the adapter.

        If ``api_key`` is None, the SDK finds credentials itself
        (ANTHROPIC_API_KEY, or a profile from ``ant auth login``).
        """
        import anthropic  # imported here so the package is only needed when this adapter is used

        self._anthropic = anthropic
        self.model = model
        kwargs: dict[str, Any] = {"timeout": timeout_seconds}
        if api_key:
            kwargs["api_key"] = api_key
        self._client = anthropic.Anthropic(**kwargs)

    def generate_json(self, system_prompt: str, user_prompt: str, schema: dict[str, Any]) -> LLMResult:
        """Send one request and return the JSON text."""
        request: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 16000,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
            # effort "medium": the judge reads a short table; deeper thinking adds
            # cost and latency without much benefit here. Raise it if quality is poor.
            "output_config": {"effort": "medium", "format": {"type": "json_schema", "schema": schema}},
        }
        if self.model in _FALLBACK_MODELS:
            request["betas"] = [_FALLBACK_BETA]
            request["fallbacks"] = "default"

        start = time.perf_counter()
        try:
            response = self._client.beta.messages.create(**request)
        except self._anthropic.APIConnectionError as exc:
            raise LLMError("Could not reach the Anthropic API.") from exc
        except self._anthropic.RateLimitError as exc:
            raise LLMError("Anthropic API rate limit hit; try again shortly.") from exc
        except self._anthropic.APIStatusError as exc:
            raise LLMError(f"Anthropic API returned HTTP {exc.status_code}.") from exc

        # Check stop_reason before reading content: a refusal has no usable answer.
        if response.stop_reason == "refusal":
            raise LLMError("Claude declined to answer (refusal).")
        text = next((block.text for block in response.content if block.type == "text"), "")
        latency_ms = int((time.perf_counter() - start) * 1000)
        return LLMResult(text=text, provider=self.provider, model=response.model, latency_ms=latency_ms)
