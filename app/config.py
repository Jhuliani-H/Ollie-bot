"""Application settings, read from environment variables (and an optional .env file).

Where this sits in the pipeline: everything else asks this module for
configuration instead of reading os.environ directly. That way there is one
place that lists every knob, its default, and its allowed values.

Example:
    >>> from app.config import get_settings
    >>> get_settings().llm_provider
    'mock'
"""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

LLMProvider = Literal["mock", "ollama", "openai", "anthropic"]

# The project folder (the one containing app/). Used so that .env and the
# database are found no matter which folder you start the server from.
PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """All runtime settings. Each field maps to an UPPER_CASE environment variable.

    For example, the field ``llm_provider`` is set with ``LLM_PROVIDER=ollama``.
    """

    # .env is read if present; real environment variables win over .env values.
    model_config = SettingsConfigDict(env_file=PROJECT_ROOT / ".env", env_file_encoding="utf-8", extra="ignore")

    # --- API ---
    # Largest .eml accepted by POST /v1/analyses (the API contract says 10 MB).
    max_upload_bytes: int = 10 * 1024 * 1024
    log_level: str = "INFO"

    # --- Database ---
    # Any SQLAlchemy URL. SQLite now; e.g. postgresql+psycopg://user:pw@host/db later.
    database_url: str = f"sqlite:///{(PROJECT_ROOT / 'phish_analyzer.db').as_posix()}"

    # --- Judge / LLM ---
    llm_provider: LLMProvider = "mock"
    # Empty means "use the adapter's default" (see app/judge/client.py).
    llm_model: str | None = None
    llm_timeout_seconds: float = 300.0

    # --- Ollama (local models) ---
    ollama_base_url: str = "http://localhost:11434"
    # Qwen3 and other "thinking" models can reason before answering. That is slow
    # on a local GPU and the evidence table is small, so it is off by default.
    ollama_think: bool = False
    # Ollama's default context window can be smaller than system prompt +
    # evidence table + answer; if it overflows, the prompt is silently cut off.
    ollama_num_ctx: int = 8192

    # --- Hosted providers ---
    # Kept as SecretStr so they never show up if settings are printed or logged.
    openai_api_key: SecretStr | None = None
    anthropic_api_key: SecretStr | None = None

    # --- Network policy ---
    # True (default): no network lookups at all; DNS-based checks report "unavailable".
    # False: SPF/DMARC records are looked up in DNS. Note that a DNS query for an
    # attacker's domain can tell the attacker someone is looking at their email.
    offline_mode: bool = True
    dns_timeout_seconds: float = 3.0


@lru_cache
def get_settings() -> Settings:
    """Return the process-wide Settings object (built once, then cached)."""
    return Settings()
