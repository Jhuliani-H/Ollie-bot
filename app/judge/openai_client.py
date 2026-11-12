"""Adapter for OpenAI models via the official ``openai`` SDK.

Where this sits in the pipeline: an LLMClient adapter. Uses OpenAI's strict
JSON-schema response format so the reply is guaranteed to parse.
"""

import time
from typing import Any

from app.judge.client import LLMClient, LLMError, LLMResult


class OpenAILLMClient(LLMClient):
    """Calls the Chat Completions API with ``response_format`` set to our JSON schema."""

    provider = "openai"

    def __init__(self, model: str, api_key: str | None = None, timeout_seconds: float = 300.0) -> None:
        """Create the adapter. If ``api_key`` is None the SDK reads OPENAI_API_KEY itself."""
        import openai  # imported here so the package is only needed when this adapter is used

        self._openai = openai
        self.model = model
        kwargs: dict[str, Any] = {"timeout": timeout_seconds}
        if api_key:
            kwargs["api_key"] = api_key
        try:
            self._client = openai.OpenAI(**kwargs)
        except openai.OpenAIError as exc:  # e.g. no API key configured
            raise LLMError(f"OpenAI client setup failed: {exc}") from exc

    def generate_json(self, system_prompt: str, user_prompt: str, schema: dict[str, Any]) -> LLMResult:
        """Send one request and return the JSON text."""
        start = time.perf_counter()
        try:
            response = self._client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                response_format={
                    "type": "json_schema",
                    "json_schema": {"name": "judge_report", "strict": True, "schema": schema},
                },
            )
        except self._openai.APIConnectionError as exc:
            raise LLMError("Could not reach the OpenAI API.") from exc
        except self._openai.APIStatusError as exc:
            raise LLMError(f"OpenAI API returned HTTP {exc.status_code}.") from exc

        message = response.choices[0].message
        if getattr(message, "refusal", None):
            raise LLMError("OpenAI model refused to answer.")
        latency_ms = int((time.perf_counter() - start) * 1000)
        return LLMResult(text=message.content or "", provider=self.provider, model=self.model, latency_ms=latency_ms)
