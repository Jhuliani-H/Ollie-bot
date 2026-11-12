"""Adapter for local models served by Ollama (e.g. qwen3:8b).

Where this sits in the pipeline: an LLMClient adapter. It calls Ollama's
native /api/chat endpoint on your own machine, so no data leaves the PC.

Ollama supports "structured outputs": when we pass a JSON Schema in the
``format`` field, Ollama constrains the model so it can only produce JSON that
fits the schema. Small local models are much more reliable with this on.
"""

import time
from typing import Any

import httpx

from app.judge.client import LLMClient, LLMError, LLMResult


class OllamaLLMClient(LLMClient):
    """Calls ``POST {base_url}/api/chat`` with ``stream=false`` and a JSON schema."""

    provider = "ollama"

    def __init__(
        self,
        model: str,
        base_url: str = "http://localhost:11434",
        timeout_seconds: float = 300.0,
        think: bool = False,
        num_ctx: int = 8192,
        http_client: httpx.Client | None = None,
    ) -> None:
        """Create the adapter.

        Args:
            model: Ollama model tag, e.g. "qwen3:8b" (see ``ollama list``).
            base_url: Where ``ollama serve`` listens.
            timeout_seconds: Generous by default: the first call also loads the model into memory.
            think: Let reasoning models think before answering (slower).
            num_ctx: Context window in tokens.
            http_client: Injected in tests to fake the server.
        """
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.think = think
        self.num_ctx = num_ctx
        self._http = http_client or httpx.Client(timeout=timeout_seconds)

    def generate_json(self, system_prompt: str, user_prompt: str, schema: dict[str, Any]) -> LLMResult:
        """Send one chat request to Ollama and return the reply text."""
        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "format": schema,
            "stream": False,
            "think": self.think,
            # temperature 0: same evidence should give (nearly) the same report.
            "options": {"temperature": 0, "num_ctx": self.num_ctx},
        }
        start = time.perf_counter()
        try:
            response = self._http.post(f"{self.base_url}/api/chat", json=body)
        except httpx.ConnectError as exc:
            raise LLMError(f"Could not reach Ollama at {self.base_url}. Is the Ollama app (or `ollama serve`) running?") from exc
        except httpx.TimeoutException as exc:
            raise LLMError("Ollama timed out. Try again (the first call loads the model) or raise LLM_TIMEOUT_SECONDS.") from exc
        except httpx.HTTPError as exc:
            raise LLMError(f"Ollama request failed: {type(exc).__name__}") from exc

        if response.status_code == 404:
            raise LLMError(f"Ollama does not have model {self.model!r}. Run: ollama pull {self.model}")
        if response.status_code != 200:
            raise LLMError(f"Ollama returned HTTP {response.status_code}: {response.text[:200]}")

        text = response.json().get("message", {}).get("content", "")
        latency_ms = int((time.perf_counter() - start) * 1000)
        return LLMResult(text=text, provider=self.provider, model=self.model, latency_ms=latency_ms)
