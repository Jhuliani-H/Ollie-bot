"""The LLMClient interface, its result type, and the factory that picks an adapter.

Where this sits in the pipeline: ``judge.py`` talks ONLY to the ``LLMClient``
interface defined here. It never imports OpenAI, Anthropic, or Ollama code
directly. Each provider lives in its own adapter file and implements one
method, ``generate_json``. Switching providers is therefore a settings
change (LLM_PROVIDER / LLM_MODEL), not a code change.

Adapters return raw text. Validating that text is the judge's job, so every
provider gets exactly the same guardrails.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from app.config import Settings

# Used when LLM_MODEL is empty. OpenAI has no default on purpose: model names
# there change often, so you must choose one explicitly.
DEFAULT_MODELS: dict[str, str | None] = {
    "mock": "mock-v1",
    "ollama": "qwen3:8b",
    "anthropic": "claude-opus-5-5",
    "openai": None,
}


class LLMError(Exception):
    """The provider call itself failed: unreachable server, bad key, refusal, timeout, etc.

    This is different from the model answering with invalid JSON; that case is
    handled (and retried) by the judge.
    """


@dataclass(frozen=True)
class LLMResult:
    """What every adapter returns.

    Attributes:
        text: The raw model output; expected to be a JSON object, but not yet validated.
        provider: Adapter name, e.g. "ollama".
        model: Model actually used, e.g. "qwen3:8b".
        latency_ms: Wall-clock time of the call, for logging.
    """

    text: str
    provider: str
    model: str
    latency_ms: int


class LLMClient(ABC):
    """Interface every LLM provider adapter implements."""

    provider: str
    model: str

    @abstractmethod
    def generate_json(self, system_prompt: str, user_prompt: str, schema: dict[str, Any]) -> LLMResult:
        """Ask the model for a single JSON object.

        Args:
            system_prompt: Instructions and rules for the model.
            user_prompt: The data to analyze (the evidence table).
            schema: JSON Schema the answer should follow. Adapters pass it to the
                provider's structured-output feature when one exists.

        Returns:
            An LLMResult with the raw text.

        Raises:
            LLMError: if the provider could not be called or refused to answer.
        """


def create_llm_client(settings: Settings) -> LLMClient:
    """Build the adapter selected by LLM_PROVIDER / LLM_MODEL.

    Imports happen inside each branch so that, for example, the ``openai``
    package is only needed if you actually use the OpenAI adapter.

    Example:
        >>> from app.config import Settings
        >>> create_llm_client(Settings(llm_provider="mock")).model
        'mock-v1'
    """
    provider = settings.llm_provider
    model = settings.llm_model or DEFAULT_MODELS.get(provider)
    if not model:
        raise LLMError(f"LLM_MODEL must be set when LLM_PROVIDER={provider}.")

    if provider == "mock":
        from app.judge.mock import MockLLMClient

        return MockLLMClient(model=model)
    if provider == "ollama":
        from app.judge.ollama_client import OllamaLLMClient

        return OllamaLLMClient(
            model=model,
            base_url=settings.ollama_base_url,
            timeout_seconds=settings.llm_timeout_seconds,
            think=settings.ollama_think,
            num_ctx=settings.ollama_num_ctx,
        )
    if provider == "openai":
        from app.judge.openai_client import OpenAILLMClient

        return OpenAILLMClient(
            model=model,
            api_key=settings.openai_api_key.get_secret_value() if settings.openai_api_key else None,
            timeout_seconds=settings.llm_timeout_seconds,
        )
    if provider == "anthropic":
        from app.judge.anthropic_client import AnthropicLLMClient

        return AnthropicLLMClient(
            model=model,
            api_key=settings.anthropic_api_key.get_secret_value() if settings.anthropic_api_key else None,
            timeout_seconds=settings.llm_timeout_seconds,
        )
    raise LLMError(f"Unknown LLM_PROVIDER: {provider!r}")
