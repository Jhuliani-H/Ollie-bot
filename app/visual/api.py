"""Independent visual-check endpoint for the extension integration team."""
import hashlib
from pathlib import Path

from fastapi import APIRouter, File, Form, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, ValidationError

from app.errors import ApiError
from app.evidence import build_evidence
from app.models import EvidenceRow
from app.parsing import ParseError, parse_email
from app.visual.checker import compare_view
from app.visual.models import VisualSnapshot
from app.visual.ocr import MAX_IMAGE_BYTES, read_screenshot


class VisualCheckResponse(BaseModel):
    capture_id: str
    ocr_status: str
    evidence: list[EvidenceRow]


def visual_router(max_upload_bytes: int) -> APIRouter:
    router = APIRouter()
    web = Path(__file__).parent / "web"

    @router.get("/visual-test", include_in_schema=False)
    def visual_test_page() -> FileResponse:
        return FileResponse(web / "index.html")

    @router.get("/visual-assets/{name}", include_in_schema=False)
    def visual_asset(name: str) -> FileResponse:
        if name not in {"demo.js", "demo.css"}:
            raise ApiError(404, "not_found")
        return FileResponse(web / name)

    @router.post("/v1/visual-demo", tags=["visual"])
    def local_visual_demo(file: UploadFile = File(...)) -> dict:
        """Local upload, automatic screenshot, snapshot and visual findings. Not Gmail."""
        from app.visual.demo import run_local_preview
        if not (file.filename or "").lower().endswith(".eml") and file.content_type != "message/rfc822":
            raise ApiError(415, "unsupported_file_type")
        raw = file.file.read(max_upload_bytes + 1)
        if len(raw) > max_upload_bytes:
            raise ApiError(413, "file_too_large")
        try:
            parsed = parse_email(raw)
        except ParseError as exc:
            raise ApiError(400, exc.code) from None
        return run_local_preview(raw, parsed)


    @router.post("/v1/visual-checks", response_model=VisualCheckResponse, tags=["visual"])
    def check_visual(
        file: UploadFile = File(...),
        snapshot: str = Form(..., max_length=1_000_000),
        screenshot: UploadFile | None = File(default=None),
    ) -> VisualCheckResponse:
        """Compare one raw email and its client capture. No image or raw email is stored.

        Screenshot must be cropped to the visible message body by the client.
        Returned ids are local to this response: merge Findings before build_evidence
        when including these checks in a complete judged analysis.
        """
        try:
            capture = VisualSnapshot.model_validate_json(snapshot)
        except ValidationError:
            raise ApiError(422, "invalid_request", "Invalid visual snapshot.") from None
        raw = file.file.read(max_upload_bytes + 1)
        if len(raw) > max_upload_bytes:
            raise ApiError(413, "file_too_large")
        if hashlib.sha256(raw).hexdigest() != capture.raw_sha256:
            raise ApiError(422, "invalid_request", "The capture is bound to a different email file.")
        try:
            email = parse_email(raw)
        except ParseError as exc:
            raise ApiError(400, exc.code) from None
        ocr = None
        if screenshot is not None:
            data = screenshot.file.read(MAX_IMAGE_BYTES + 1)
            if len(data) > MAX_IMAGE_BYTES:
                raise ApiError(413, "file_too_large")
            ocr = read_screenshot(data)
            if ocr.status == "invalid_image":
                raise ApiError(422, "invalid_request", "Screenshot must be a bounded PNG or JPEG image.")
        return VisualCheckResponse(capture_id=capture.capture_id,
                                   ocr_status=ocr.status if ocr else "not_provided",
                                   evidence=build_evidence(compare_view(email, capture, ocr)))

    return router
