"""pytest fixtures shared by all tests.

Every test runs with LLM_PROVIDER=mock and OFFLINE_MODE=true, ignores .env,
and uses its own temporary SQLite database.
"""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """Test settings: mock judge, offline, temporary database. Explicit values beat env vars."""
    return Settings(
        _env_file=None,
        llm_provider="mock",
        llm_model=None,
        offline_mode=True,
        database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
    )


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    """An API client. In TestClient, background tasks finish before the POST call returns."""
    with TestClient(create_app(settings)) as test_client:
        yield test_client
