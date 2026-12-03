"""pytest fixtures shared by all tests.

Every test runs with LLM_PROVIDER=mock and OFFLINE_MODE=true, ignores .env,
and uses its own temporary SQLite database.
"""

import os
from collections.abc import Iterator
from pathlib import Path

# Importing app.main builds the module-level app from your real .env and terminal.
# A REMOTE_MODE=true there (for a shared session) would stop that import without its
# token, so the test process switches remote mode off before importing. Real
# environment variables override .env, and only this test process is affected.
os.environ["REMOTE_MODE"] = "false"
os.environ.pop("API_TOKEN", None)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """Test settings: mock judge, offline, temporary database. Explicit values beat env vars."""
    return Settings(
        _env_file=None,
        llm_provider="mock",
        llm_model=None,
        offline_mode=True,
        database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        # Explicit, so an API_TOKEN or REMOTE_MODE set in your terminal can't change the tests.
        api_token=None,
        remote_mode=False,
    )


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    """An API client. In TestClient, background tasks finish before the POST call returns."""
    with TestClient(create_app(settings)) as test_client:
        yield test_client
