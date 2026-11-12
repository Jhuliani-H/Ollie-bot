"""API tests: the API contract, error format, limits, and the optional local test page."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import FRONTEND_DIR, create_app
from tests.helpers import UnreachableLLM, build_eml, load_fixture

# frontend/ is kept only on the author's PC (it is in .gitignore), so these
# tests skip themselves in a fresh clone instead of failing.
needs_local_frontend = pytest.mark.skipif(
    not (FRONTEND_DIR / "index.html").is_file(), reason="frontend/ is local-only and not in this checkout"
)


def upload(client: TestClient, content: bytes, name: str = "mail.eml", mime: str = "message/rfc822"):
    return client.post("/v1/analyses", files={"file": (name, content, mime)})


def assert_error(response, status: int, code: str) -> None:
    assert response.status_code == status
    body = response.json()
    assert set(body) == {"error"} and body["error"]["code"] == code and body["error"]["message"]


def test_health(client: TestClient) -> None:
    response = client.get("/v1/health")
    assert response.status_code == 200 and response.json() == {"status": "ok"}


def test_upload_returns_202_queued(client: TestClient) -> None:
    response = upload(client, load_fixture("clean_newsletter.eml"))
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "queued" and len(body["id"]) == 36


def test_finished_analysis_has_report_and_evidence(client: TestClient) -> None:
    analysis_id = upload(client, load_fixture("phish_homograph.eml")).json()["id"]
    body = client.get(f"/v1/analyses/{analysis_id}").json()
    assert body["id"] == analysis_id and body["status"] == "done"
    assert body["report"]["verdict"] == "phishing"
    assert body["report"]["provider"] == "mock" and 0 <= body["report"]["rule_score"] <= 100
    assert body["evidence"][0]["id"] == "E01"
    assert "error" not in body


def test_unknown_or_malformed_id_is_404(client: TestClient) -> None:
    assert_error(client.get("/v1/analyses/00000000-0000-4000-8000-000000000000"), 404, "not_found")
    assert_error(client.get("/v1/analyses/../../etc/passwd"), 404, "not_found")


def test_wrong_file_type_is_415(client: TestClient) -> None:
    assert_error(upload(client, b"hello", name="notes.txt", mime="text/plain"), 415, "unsupported_file_type")


def test_empty_file_is_400(client: TestClient) -> None:
    assert_error(upload(client, b""), 400, "empty_file")


def test_missing_file_field_is_422(client: TestClient) -> None:
    assert_error(client.post("/v1/analyses"), 422, "invalid_request")


def test_file_over_limit_is_413(tmp_path) -> None:
    settings = Settings(_env_file=None, llm_provider="mock", max_upload_bytes=1000,
                        database_url=f"sqlite:///{(tmp_path / 'small.db').as_posix()}")
    with TestClient(create_app(settings)) as small:
        assert_error(upload(small, build_eml(text="x" * 5000)), 413, "file_too_large")
        # Far over the limit: rejected by the body-size middleware before parsing the upload.
        assert_error(upload(small, b"x" * 200_000), 413, "file_too_large")


def test_non_email_upload_ends_as_failed(client: TestClient) -> None:
    analysis_id = upload(client, b"\x89PNG\r\n\x1a\n binary").json()["id"]
    body = client.get(f"/v1/analyses/{analysis_id}").json()
    assert body["status"] == "failed" and body["error"]["code"] == "not_an_email"
    assert "report" not in body


def test_unreachable_judge_fails_but_keeps_evidence(settings: Settings) -> None:
    with TestClient(create_app(settings, llm_client=UnreachableLLM())) as down:
        analysis_id = upload(down, load_fixture("clean_newsletter.eml")).json()["id"]
        body = down.get(f"/v1/analyses/{analysis_id}").json()
    assert body["status"] == "failed" and body["error"]["code"] == "llm_unavailable"
    assert len(body["evidence"]) > 10  # the checks did run


def test_unknown_route_uses_error_format(client: TestClient) -> None:
    assert_error(client.get("/v1/nothing-here"), 404, "not_found")
    assert_error(client.delete("/v1/health"), 405, "method_not_allowed")


@needs_local_frontend
def test_frontend_is_served_with_security_headers(client: TestClient) -> None:
    page = client.get("/")
    assert page.status_code == 200 and "Phishing Email Analyzer" in page.text
    assert "script-src 'self'" in page.headers["content-security-policy"]
    assert page.headers["x-content-type-options"] == "nosniff"
    for asset in ("app.js", "styles.css"):
        assert client.get(f"/static/{asset}").status_code == 200


@needs_local_frontend
def test_frontend_never_uses_innerhtml() -> None:
    # Excerpts are attacker-written; inserting them as HTML would allow script injection.
    assert "innerHTML" not in (FRONTEND_DIR / "app.js").read_text(encoding="utf-8").replace(
        "NEVER innerHTML", "").replace("never innerHTML", "")


def test_api_works_without_the_local_frontend(settings: Settings, tmp_path: Path) -> None:
    # A fresh clone of the shared repository has no frontend/ folder; the server must still start.
    with TestClient(create_app(settings, frontend_dir=tmp_path / "no-frontend")) as client:
        assert client.get("/v1/health").json() == {"status": "ok"}
        response = upload(client, load_fixture("clean_newsletter.eml"))
        assert response.status_code == 202
        assert client.get(f"/v1/analyses/{response.json()['id']}").json()["status"] == "done"
        landing = client.get("/", follow_redirects=False)
        assert landing.status_code == 307 and landing.headers["location"] == "/docs"
        assert client.get("/static/app.js").status_code == 404
