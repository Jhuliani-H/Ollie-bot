"""The extension's visual capture sent with an upload (POST /v1/analyses).

Covers: the upload's checks of the optional snapshot and screenshot, OCR inside the
background job, visual findings joining the judged evidence table, the job runners
passing the capture along, and the screenshot never being stored.
OCR is replaced by a fake here (the real one is tested in test_visual_ocr.py), so
these tests need neither Pillow nor Tesseract.
"""
import struct
import zlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.jobs import InlineJobRunner
from app.judge.mock import MockLLMClient
from app.main import create_app
from app.pipeline import VisualCapture, analyze_email
from app.visual.checker import OCRResult
from app.visual.ocr import MAX_IMAGE_BYTES
from tests.test_visual import RAW, TEXT, snapshot

MARKER = b"Ollie-screenshot-marker-7731"


def png(text: bytes = MARKER) -> bytes:
    """A real 1x1 PNG that also carries ``text`` in a tEXt chunk (to find it in storage)."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    header = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    signature = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
    return (signature + chunk(b"IHDR", header) + chunk(b"tEXt", b"Comment" + bytes([0]) + text)
            + chunk(b"IDAT", zlib.compress(bytes([0, 255, 255, 255]))) + chunk(b"IEND", b""))


@pytest.fixture
def fake_ocr(monkeypatch):
    """Replace OCR in the pipeline; records the pictures it was given."""
    pictures = []

    def read(data):
        pictures.append(data)
        return OCRResult("ok", TEXT, .95)

    monkeypatch.setattr("app.pipeline.read_screenshot", read)
    return pictures


def upload(client: TestClient, raw: bytes = RAW, capture: str | None = None, picture: bytes | None = None):
    files = {"file": ("message.eml", raw, "message/rfc822")}
    if picture is not None:
        files["screenshot"] = ("message.png", picture, "image/png")
    return client.post("/v1/analyses", files=files, data={"snapshot": capture} if capture is not None else None)


def finished(client: TestClient, response) -> dict:
    assert response.status_code == 202, response.text
    body = client.get(f"/v1/analyses/{response.json()['id']}").json()
    assert body["status"] == "done", body
    return body


def visual_rows(body: dict) -> dict:
    return {row["check"]: row for row in body["evidence"] if row["check"].startswith("visual_")}


# --------------------------------------------------------------------------- #
# Upload with and without a capture                                           #
# --------------------------------------------------------------------------- #


def test_capture_with_screenshot_joins_the_judged_evidence(client, fake_ocr):
    picture = png()
    body = finished(client, upload(client, capture=snapshot().model_dump_json(), picture=picture))
    rows = visual_rows(body)
    assert set(rows) == {"visual_capture", "visual_text_match", "visual_hidden_text", "visual_link_target",
                         "visual_image_text"}
    assert rows["visual_text_match"]["result"] == "pass"
    assert rows["visual_image_text"]["result"] == "pass"  # the (fake) OCR ran on the uploaded picture
    assert fake_ocr == [picture]
    ids = [row["id"] for row in body["evidence"]]
    assert len(ids) == len(set(ids))  # one numbering for detectors and visual checks
    assert body["report"]["verdict"]


def test_snapshot_without_screenshot_skips_ocr(client, fake_ocr):
    rows = visual_rows(finished(client, upload(client, capture=snapshot().model_dump_json())))
    assert rows["visual_text_match"]["result"] == "pass"
    assert rows["visual_image_text"]["result"] == "unavailable"
    assert fake_ocr == []


def test_upload_without_capture_is_unchanged(client, fake_ocr):
    assert visual_rows(finished(client, upload(client))) == {}
    assert fake_ocr == []


@pytest.mark.parametrize("capture,picture,raw,reason", [
    (None, png(), RAW, "screenshot without its snapshot"),
    ("{}", None, RAW, "snapshot that is not a valid capture"),
    ("not json", None, RAW, "snapshot that is not JSON"),
    (snapshot().model_dump_json(), None, RAW + b"changed", "snapshot of a different email"),
    (snapshot().model_dump_json(), b"not an image", RAW, "screenshot that is not PNG or JPEG"),
    (snapshot().model_dump_json(), b"", RAW, "empty screenshot"),
])
def test_unusable_capture_is_refused(client, capture, picture, raw, reason):
    response = upload(client, raw=raw, capture=capture, picture=picture)
    assert response.status_code == 422, reason
    assert response.json()["error"]["code"] == "invalid_request"
    assert TEXT not in response.text  # never echo email content


def test_screenshot_over_the_limit_is_413(client):
    too_big = png() + bytes(MAX_IMAGE_BYTES)
    response = upload(client, capture=snapshot().model_dump_json(), picture=too_big)
    assert response.status_code == 413
    assert response.json()["error"] == {"code": "file_too_large", "message": "The screenshot is larger than 6 MB."}


def test_body_over_the_combined_limit_is_refused_before_reading(tmp_path):
    settings = Settings(_env_file=None, llm_provider="mock", max_upload_bytes=1000,
                        database_url=f"sqlite:///{(tmp_path / 'small.db').as_posix()}")
    with TestClient(create_app(settings)) as small:
        response = upload(small, capture=snapshot().model_dump_json(), picture=png() + bytes(8 * 1024 * 1024))
        assert response.status_code == 413
        # The general message comes from the size guard that runs before the body is read.
        assert response.json()["error"] == {"code": "file_too_large",
                                            "message": "The file is larger than the upload limit."}


def test_screenshot_is_never_stored(client, fake_ocr, tmp_path: Path):
    finished(client, upload(client, capture=snapshot().model_dump_json(), picture=png()))
    stored = b"".join(path.read_bytes() for path in tmp_path.glob("test.db*"))  # includes the -wal journal
    assert stored
    assert MARKER not in stored


# --------------------------------------------------------------------------- #
# Pipeline and job runner                                                     #
# --------------------------------------------------------------------------- #


def test_ocr_runs_inside_the_analyzing_step(monkeypatch):
    events = []
    monkeypatch.setattr("app.pipeline.read_screenshot",
                        lambda data: events.append("ocr") or OCRResult("ok", TEXT, .95))
    analyze_email(RAW, MockLLMClient(), on_status=events.append, visual_snapshot=snapshot(), visual_screenshot=png())
    assert events == ["parsing", "analyzing", "ocr", "judging"]


def test_given_ocr_result_is_not_read_again(monkeypatch):
    monkeypatch.setattr("app.pipeline.read_screenshot", lambda data: pytest.fail("OCR should not run twice"))
    result = analyze_email(RAW, MockLLMClient(), visual_snapshot=snapshot(),
                           visual_ocr=OCRResult("ok", TEXT, .95), visual_screenshot=png())
    assert any(row.check == "visual_image_text" and row.result == "pass" for row in result.evidence)


def test_job_runner_passes_the_capture_to_the_job():
    calls = []
    runner = InlineJobRunner(lambda analysis_id, raw, visual=None: calls.append((analysis_id, raw, visual)))
    capture = VisualCapture(snapshot(), png())
    runner.submit("with", RAW, visual=capture)
    runner.submit("without", RAW)
    assert calls == [("with", RAW, capture), ("without", RAW, None)]
