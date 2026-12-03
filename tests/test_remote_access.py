"""Remote access: the API token, remote mode, the job cap and retention (deleting old analyses).

These protect the server when it is shared with a partner over Tailscale
(README, "Sharing the server with a partner").
"""
import logging
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from app.config import Settings
from app.db import AnalysisRecord, AnalysisRepository, create_db_engine, init_db
from app.main import MIN_REMOTE_TOKEN_LENGTH, create_app
from app.models import EvidenceRow
from tests.helpers import load_fixture

TOKEN = "Ollie-test-token-" + "x" * 30  # 47 characters, like a real generated token
EMAIL = load_fixture("clean_newsletter.eml")


def settings_for(tmp_path: Path, **changes) -> Settings:
    values = dict(_env_file=None, llm_provider="mock", llm_model=None, offline_mode=True,
                  database_url=f"sqlite:///{(tmp_path / 'remote.db').as_posix()}", api_token=None, remote_mode=False)
    values.update(changes)
    return Settings(**values)


@contextmanager
def running(tmp_path: Path, **changes) -> Iterator[TestClient]:
    with TestClient(create_app(settings_for(tmp_path, **changes))) as client:
        yield client


def bearer(token: str = TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def upload(client: TestClient, headers=None):
    return client.post("/v1/analyses", files={"file": ("mail.eml", EMAIL, "message/rfc822")}, headers=headers)


# --------------------------------------------------------------------------- #
# API token                                                                   #
# --------------------------------------------------------------------------- #


def test_without_api_token_nothing_is_checked(tmp_path):
    with running(tmp_path) as client:
        assert upload(client).status_code == 202


@pytest.mark.parametrize("header", [None, "Bearer wrong-token", f"Basic {TOKEN}", TOKEN, "Bearer", f"Bearer {TOKEN}x"])
def test_missing_or_wrong_token_is_refused(tmp_path, header):
    with running(tmp_path, api_token=TOKEN) as client:
        response = upload(client, {"Authorization": header} if header else None)
        assert response.status_code == 401
        assert response.json() == {"error": {"code": "unauthorized", "message": "A valid API token is required."}}
        assert response.headers["www-authenticate"] == "Bearer"
        assert TOKEN not in response.text


def test_right_token_works_for_upload_and_result(tmp_path):
    with running(tmp_path, api_token=TOKEN) as client:
        created = upload(client, bearer())
        assert created.status_code == 202
        result_url = f"/v1/analyses/{created.json()['id']}"
        assert client.get(result_url, headers=bearer()).json()["status"] == "done"
        assert client.get(result_url).status_code == 401  # reading results needs the token too
        assert upload(client, {"Authorization": f"bearer {TOKEN}"}).status_code == 202  # scheme in any case
        assert upload(client, {"Authorization": f"Bearer  {TOKEN} "}).status_code == 202  # stray spaces


def test_unusual_header_values_never_crash(tmp_path):
    with running(tmp_path, api_token=TOKEN) as client:
        for value in ["Bearer tökén".encode("latin-1"), ("Bearer " + "a" * 5000).encode()]:
            assert upload(client, {"Authorization": value}).status_code == 401


def test_health_needs_no_token(tmp_path):
    with running(tmp_path, api_token=TOKEN, remote_mode=True) as client:
        assert client.get("/v1/health").json() == {"status": "ok"}


def test_refused_requests_are_logged_without_the_token(tmp_path, caplog):
    near_miss = TOKEN[:-1] + "Z"
    with running(tmp_path, api_token=TOKEN) as client, caplog.at_level(logging.WARNING, logger="app"):
        upload(client, bearer(near_miss))
    messages = [record.getMessage() for record in caplog.records]
    assert any("invalid API token" in message for message in messages)
    assert not any(near_miss in message or TOKEN in message for message in messages)


def test_empty_token_in_env_file_means_no_token(tmp_path, monkeypatch):
    monkeypatch.delenv("API_TOKEN", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("API_TOKEN=" + chr(10), encoding="utf-8")
    assert Settings(_env_file=env_file).api_token is None


# --------------------------------------------------------------------------- #
# Remote mode                                                                 #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("token", [None, "", "short-token", "x" * (MIN_REMOTE_TOKEN_LENGTH - 1)])
def test_remote_mode_refuses_to_start_without_a_strong_token(tmp_path, token):
    with pytest.raises(RuntimeError, match="API_TOKEN"):
        create_app(settings_for(tmp_path, remote_mode=True, api_token=token))


HIDDEN_IN_REMOTE_MODE = [
    ("GET", "/docs"), ("GET", "/redoc"), ("GET", "/openapi.json"), ("GET", "/"),
    ("GET", "/visual-test"), ("GET", "/visual-assets/demo.js"),
    ("POST", "/v1/visual-demo"), ("POST", "/v1/visual-checks"),
]


def test_remote_mode_hides_docs_and_visual_routes(tmp_path):
    with running(tmp_path, api_token=TOKEN, remote_mode=True) as client:
        for method, path in HIDDEN_IN_REMOTE_MODE:
            response = client.request(method, path, headers=bearer(), follow_redirects=False)
            assert response.status_code == 404, (method, path)
            assert response.json()["error"]["code"] == "not_found"
        created = upload(client, bearer())
        assert created.status_code == 202
        assert client.get(f"/v1/analyses/{created.json()['id']}", headers=bearer()).json()["status"] == "done"


def test_local_mode_keeps_docs_and_visual_page(tmp_path):
    with running(tmp_path) as client:
        assert client.get("/docs").status_code == 200
        assert client.get("/openapi.json").status_code == 200
        assert client.get("/visual-test").status_code == 200
        assert client.get("/", follow_redirects=False).status_code in (200, 307)


# --------------------------------------------------------------------------- #
# Job cap                                                                     #
# --------------------------------------------------------------------------- #


def test_uploads_are_refused_while_too_many_analyses_are_unfinished(tmp_path):
    with running(tmp_path, max_pending_analyses=2) as client:
        repo: AnalysisRepository = client.app.state.repo
        waiting = [str(uuid.uuid4()) for _ in range(2)]
        for analysis_id in waiting:
            repo.create(analysis_id)  # "queued", as if still waiting for the AI
        refused = upload(client)
        assert refused.status_code == 429
        assert refused.json()["error"]["code"] == "too_busy"
        assert refused.headers["retry-after"] == "60"
        assert repo.count_unfinished() == 2  # the refused upload left nothing behind
        repo.mark_failed(waiting[0], "internal_error")
        assert upload(client).status_code == 202


# --------------------------------------------------------------------------- #
# Retention                                                                   #
# --------------------------------------------------------------------------- #


def make_older(settings: Settings, analysis_id: str, days: int) -> None:
    engine = create_db_engine(settings.database_url)
    with engine.begin() as connection:
        connection.execute(update(AnalysisRecord).where(AnalysisRecord.id == analysis_id)
                           .values(created_at=datetime.now(UTC) - timedelta(days=days)))
    engine.dispose()


def stored_rows(settings: Settings, analysis_id: str) -> tuple[int, int, int]:
    """How many analyses / evidence rows / reports exist for one analysis id."""
    with closing(sqlite3.connect(settings.database_url.removeprefix("sqlite:///"))) as db:
        return tuple(db.execute(f"select count(*) from {table} where {column} = ?", (analysis_id,)).fetchone()[0]
                     for table, column in (("analyses", "id"), ("evidence_rows", "analysis_id"),
                                           ("reports", "analysis_id")))


def test_old_analyses_are_deleted_when_an_email_is_uploaded(tmp_path):
    settings = settings_for(tmp_path)
    with TestClient(create_app(settings)) as client:
        old, recent = upload(client).json()["id"], upload(client).json()["id"]
        make_older(settings, old, days=8)
        make_older(settings, recent, days=6)
        assert stored_rows(settings, old)[0] == 1 and stored_rows(settings, old)[1] > 0
        assert upload(client).status_code == 202  # every upload cleans up first
        assert stored_rows(settings, old) == (0, 0, 0)  # evidence and report went with it
        assert client.get(f"/v1/analyses/{old}").status_code == 404
        assert client.get(f"/v1/analyses/{recent}").json()["status"] == "done"


def test_old_analyses_are_deleted_at_startup(tmp_path):
    settings = settings_for(tmp_path)
    with TestClient(create_app(settings)) as client:
        old = upload(client).json()["id"]
    make_older(settings, old, days=30)
    with TestClient(create_app(settings)) as client:
        assert client.get(f"/v1/analyses/{old}").status_code == 404
    assert stored_rows(settings, old) == (0, 0, 0)


def test_retention_zero_keeps_everything(tmp_path):
    settings = settings_for(tmp_path, retention_days=0)
    with TestClient(create_app(settings)) as client:
        old = upload(client).json()["id"]
    make_older(settings, old, days=400)
    with TestClient(create_app(settings)) as client:
        upload(client)
        assert client.get(f"/v1/analyses/{old}").json()["status"] == "done"


def test_deleted_text_does_not_stay_in_the_database_file(tmp_path):
    # Without secure_delete, SQLite only marks deleted rows as free space and the
    # text could still be read from the file.
    marker = "Zebra-Marmalade-retention-check"
    db_path = tmp_path / "secure.db"
    engine = create_db_engine(f"sqlite:///{db_path.as_posix()}")
    init_db(engine)
    repo = AnalysisRepository(engine)
    analysis_id = str(uuid.uuid4())
    repo.create(analysis_id)
    repo.save_evidence(analysis_id, [EvidenceRow(id="E01", category="internal", check="x", result="info",
                                                 severity="low", confidence=0.5, summary="s", location="body",
                                                 excerpt=marker)])
    assert repo.delete_older_than(datetime.now(UTC) + timedelta(days=1)) == 1
    engine.dispose()  # closing the last connection writes the journal back into the file
    stored = b"".join(path.read_bytes() for path in tmp_path.glob("secure.db*"))
    assert stored and marker.encode() not in stored
