"""The FastAPI application: routes, error handling, and the optional local test page.

Where this sits: the entry point. The Ollie Chrome extension (ollie-chrome-extensio/) calls:
- POST /v1/analyses        upload an .eml, optionally with the extension's capture of
                           the message (snapshot + screenshot); returns 202 {"id", "status": "queued"}
- GET  /v1/analyses/{id}   poll status; returns the report and evidence when done
- GET  /v1/health          liveness check
- GET  /                   the old local test page if a frontend/ folder exists (it is
                           in .gitignore), otherwise a redirect to the API docs (/docs)
The visual checker's own routes (/v1/visual-checks, /visual-test) are in app/visual/api.py.

The upload endpoint only stores a "queued" row and hands the bytes to the
JobRunner; the slow work (parse, OCR, detect, judge) runs in the background.

Access control (see the README, "Sharing the server with a partner"):
- API_TOKEN set: every /v1/analyses request needs "Authorization: Bearer <token>".
- REMOTE_MODE=true: requires a strong API_TOKEN, hides /docs, /redoc and
  /openapi.json, and switches off the visual routes. The server still listens
  on 127.0.0.1 only; Tailscale ("tailscale serve") forwards the partner's requests.
- Always: uploads get 429 while MAX_PENDING_ANALYSES analyses are unfinished, and
  analyses older than RETENTION_DAYS are deleted.

Run it (from the project folder, venv active):
    uvicorn app.main:app --reload
then open http://localhost:8000
"""

import hashlib
import logging
import re
import secrets
import threading
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.formparsers import MultiPartParser
from pydantic import ValidationError
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.visual.api import visual_router
from app.visual.models import VisualSnapshot
from app.visual.ocr import MAX_IMAGE_BYTES, is_png_or_jpeg
from app.config import PROJECT_ROOT, Settings, get_settings
from app.db import AnalysisRepository, create_db_engine, init_db
from app.detectors import DetectorContext
from app.errors import ApiError, error_detail
from app.jobs import BackgroundTaskJobRunner, JobRunner
from app.judge import LLMClient, LLMError, create_llm_client
from app.models import AnalysisCreated, AnalysisView, ErrorResponse, HealthResponse
from app.parsing import ParseLimits
from app.pipeline import VisualCapture, run_analysis_job

logger = logging.getLogger("app")

FRONTEND_DIR = PROJECT_ROOT / "frontend"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
# Room for the multipart wrapping around the file (boundaries, part headers).
_MULTIPART_OVERHEAD = 64 * 1024
# Extra room for the optional visual capture: a screenshot (MAX_IMAGE_BYTES) and a
# page snapshot (at most 1,000,000 characters, the same limit /v1/visual-checks uses).
_SNAPSHOT_MAX_CHARS = 1_000_000
_VISUAL_ALLOWANCE = MAX_IMAGE_BYTES + _SNAPSHOT_MAX_CHARS
# Routes whose request body may contain a visual capture besides the email.
_VISUAL_PATHS = frozenset({"/v1/analyses", "/v1/visual-checks"})
_ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    status: {"model": ErrorResponse} for status in (400, 401, 404, 413, 415, 422, 429, 500)
}
# secrets.token_urlsafe(32) gives 43 characters; anything shorter is too guessable
# for a server reachable from another network.
MIN_REMOTE_TOKEN_LENGTH = 32


# --------------------------------------------------------------------------- #
# Middleware                                                                  #
# --------------------------------------------------------------------------- #


class _BodyTooLarge(Exception):
    pass


class BodySizeLimitMiddleware:
    """Reject request bodies over ``max_bytes`` BEFORE they are read into memory.

    Without this, the multipart parser would read a 2 GB upload completely
    before our endpoint could check its size. Checks the Content-Length
    header first, then counts the bytes actually received (a client can lie
    about Content-Length or leave it out).
    """

    def __init__(self, app: ASGIApp, max_bytes: int, visual_max_bytes: int | None = None) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.visual_max_bytes = visual_max_bytes or max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        max_bytes = self.visual_max_bytes if scope.get("path") in _VISUAL_PATHS else self.max_bytes
        declared = dict(scope.get("headers", [])).get(b"content-length")
        if declared is not None and declared.isdigit() and int(declared) > max_bytes:
            await _send_too_large(send)
            return

        received = 0
        response_started = False

        async def limited_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > max_bytes:
                    raise _BodyTooLarge()
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            response_started = response_started or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLarge:
            if not response_started:
                await _send_too_large(send)


async def _send_too_large(send: Send) -> None:
    response = JSONResponse({"error": error_detail("file_too_large").model_dump()}, status_code=413)
    await send({"type": "http.response.start", "status": 413, "headers": response.raw_headers})
    await send({"type": "http.response.body", "body": response.body})


async def security_headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    """Add browser security headers to every response.

    The Content-Security-Policy only allows our own scripts and styles, so even
    if attacker text from an email ended up in the page, the browser would
    refuse to run it. (/docs is skipped: Swagger UI loads its own scripts.)
    """
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
    if request.url.path.startswith("/v1/"):
        response.headers["Cache-Control"] = "no-store"  # reports shouldn't linger in caches
    return response


# --------------------------------------------------------------------------- #
# Dependencies                                                                #
# --------------------------------------------------------------------------- #


def require_api_token(request: Request) -> None:
    """Check the bearer token on protected routes (all /v1/analyses and visual routes).

    When API_TOKEN is set, the request must send ``Authorization: Bearer <token>``.
    Without API_TOKEN (local use) nothing is checked.

    Raises:
        ApiError: 401 "unauthorized" for a missing, malformed or wrong token.
    """
    expected = request.app.state.settings.api_token
    if expected is None:
        return
    scheme, _, given = request.headers.get("Authorization", "").partition(" ")
    # compare_digest takes the same time however much of the token matches, so it
    # can't be guessed one character at a time. Bytes, because it refuses non-ASCII str.
    valid = scheme.lower() == "bearer" and secrets.compare_digest(
        given.strip().encode("utf-8"), expected.get_secret_value().encode("utf-8"))
    if not valid:
        # Never log the header itself: a near-miss could be the real token with a typo.
        logger.warning("rejected %s %s: missing or invalid API token", request.method, request.url.path)
        raise ApiError(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})


def get_repo(request: Request) -> AnalysisRepository:
    """The repository created at startup."""
    return request.app.state.repo


def get_job_runner(request: Request, background_tasks: BackgroundTasks) -> JobRunner:
    """The JobRunner for this request. Swap the class here to move jobs to a queue (see jobs.py)."""
    return BackgroundTaskJobRunner(background_tasks, request.app.state.job)


def visual_capture_from_upload(raw: bytes, snapshot: str | None,
                               screenshot: UploadFile | None) -> VisualCapture | None:
    """Check the optional visual capture sent with an upload.

    The Chrome extension sends its snapshot of the message as Gmail showed it, and
    a screenshot of the message body, so the visual checks join the judged report.
    Both are optional, but a screenshot without its snapshot can't be compared.

    Args:
        raw: The uploaded email bytes; the snapshot must be bound to them by SHA-256.
        snapshot: The snapshot as JSON text, or None.
        screenshot: The screenshot upload, or None.

    Returns:
        The capture to analyze, or None when none was sent.

    Raises:
        ApiError: 422 for an unusable capture, 413 for a screenshot over the limit.
    """
    if snapshot is None:
        if screenshot is not None:
            raise ApiError(422, "invalid_request", "A screenshot must be sent together with its page snapshot.")
        return None
    try:
        parsed = VisualSnapshot.model_validate_json(snapshot)
    except ValidationError:
        raise ApiError(422, "invalid_request", "Invalid visual snapshot.") from None
    if hashlib.sha256(raw).hexdigest() != parsed.raw_sha256:
        raise ApiError(422, "invalid_request", "The capture is bound to a different email file.")
    image = None
    if screenshot is not None:
        image = screenshot.file.read(MAX_IMAGE_BYTES + 1)  # at most one byte past the limit
        if len(image) > MAX_IMAGE_BYTES:
            raise ApiError(413, "file_too_large",
                           f"The screenshot is larger than {MAX_IMAGE_BYTES // (1024 * 1024)} MB.")
        if not is_png_or_jpeg(image):
            raise ApiError(422, "invalid_request", "The screenshot must be a PNG or JPEG image.")
    return VisualCapture(parsed, image)


# --------------------------------------------------------------------------- #
# App factory                                                                 #
# --------------------------------------------------------------------------- #


def _configure_logging(level: str) -> None:
    root = logging.getLogger()
    if not root.handlers:  # uvicorn configures its own loggers; add ours only if nothing exists
        logging.basicConfig(format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("app").setLevel(level.upper())


def create_app(
    settings: Settings | None = None,
    llm_client: LLMClient | None = None,
    detector_context: DetectorContext | None = None,
    frontend_dir: Path = FRONTEND_DIR,
) -> FastAPI:
    """Build the FastAPI app.

    Args:
        settings: Defaults to the environment / .env settings.
        llm_client: Inject a fake LLM in tests; defaults to LLM_PROVIDER's adapter.
        detector_context: Inject a fake DNS resolver in tests.
        frontend_dir: Folder of the optional local test page. If it has no
            index.html, the page is skipped and "/" redirects to /docs.

    Returns:
        The configured app. The database and LLM client are created at startup.
    """
    settings = settings or get_settings()
    if settings.remote_mode:
        token = settings.api_token.get_secret_value() if settings.api_token else ""
        if len(token) < MIN_REMOTE_TOKEN_LENGTH:
            # Refuse to start rather than serve another network without real protection.
            raise RuntimeError(
                f"REMOTE_MODE=true needs an API_TOKEN of at least {MIN_REMOTE_TOKEN_LENGTH} characters. "
                'Generate one with: python -c "import secrets; print(secrets.token_urlsafe(32))"')
    limits = ParseLimits(max_bytes=settings.max_upload_bytes)
    ctx = detector_context or DetectorContext.from_settings(settings)
    # Counting unfinished analyses and creating a new one must not interleave between
    # two simultaneous uploads, or both could slip under the cap.
    admission = threading.Lock()

    def delete_expired(repo: AnalysisRepository) -> None:
        if settings.retention_days:
            cutoff = datetime.now(UTC) - timedelta(days=settings.retention_days)
            removed = repo.delete_older_than(cutoff)
            if removed:
                logger.info("deleted %d analysis(es) older than %d days", removed, settings.retention_days)

    # Starlette writes uploads bigger than 1 MB to a temporary file on disk.
    # Raising the threshold above our upload limit keeps every upload in memory,
    # so the raw email is never written to disk.
    MultiPartParser.spool_max_size = max(MultiPartParser.spool_max_size,
                                         settings.max_upload_bytes + _MULTIPART_OVERHEAD)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        _configure_logging(settings.log_level)
        engine = create_db_engine(settings.database_url)
        init_db(engine)
        repo = AnalysisRepository(engine)
        interrupted = repo.fail_unfinished("interrupted")
        if interrupted:
            logger.warning("%d unfinished analysis(es) from a previous run were marked failed", interrupted)
        delete_expired(repo)
        try:
            client = llm_client or create_llm_client(settings)
        except LLMError as exc:
            raise RuntimeError(f"LLM setup failed: {exc}") from exc
        app.state.repo = repo
        app.state.job = partial(run_analysis_job, repo=repo, client=client, ctx=ctx, limits=limits)
        logger.info("ready: llm=%s/%s offline_mode=%s database=%s", client.provider, client.model,
                    settings.offline_mode, engine.dialect.name)  # dialect only: a URL may contain a password
        logger.info("access: remote_mode=%s api_token=%s max_pending=%d retention_days=%d",
                    settings.remote_mode, "set" if settings.api_token else "not set",
                    settings.max_pending_analyses, settings.retention_days)  # never the token itself
        yield
        engine.dispose()

    # In remote mode the partner only needs /v1/analyses: the interactive docs would
    # map out the API for anyone who reaches it, so they are switched off entirely.
    show_docs = not settings.remote_mode
    app = FastAPI(
        title="Phishing Email Analyzer",
        version="0.1.0",
        description="Upload a suspicious .eml; get a verdict backed by an evidence table.",
        lifespan=lifespan,
        docs_url="/docs" if show_docs else None,
        redoc_url="/redoc" if show_docs else None,
        openapi_url="/openapi.json" if show_docs else None,
    )
    app.state.settings = settings  # read by require_api_token
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_upload_bytes + _MULTIPART_OVERHEAD,
                       visual_max_bytes=settings.max_upload_bytes + _VISUAL_ALLOWANCE + _MULTIPART_OVERHEAD)
    app.middleware("http")(security_headers)

    # ---- error handlers: every error becomes {"error": {"code", "message"}} ----
    @app.exception_handler(ApiError)
    async def handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse({"error": exc.detail.model_dump()}, status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Name the bad fields, but never echo the submitted values back.
        fields = sorted({str(err["loc"][-1]) for err in exc.errors() if err.get("loc")})
        message = f"Missing or invalid field(s): {', '.join(fields)}." if fields else None
        return JSONResponse({"error": error_detail("invalid_request", message).model_dump()}, status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed", 413: "file_too_large"}.get(exc.status_code)
        detail = error_detail(code) if code else error_detail("invalid_request", str(exc.detail))
        return JSONResponse({"error": detail.model_dump()}, status_code=exc.status_code)

    @app.exception_handler(Exception)
    async def handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        logger.error("unhandled %s on %s %s", type(exc).__name__, request.method, request.url.path)
        return JSONResponse({"error": error_detail("internal_error").model_dump()}, status_code=500)

    if not settings.remote_mode:
        # The visual test page starts a Chromium browser per request: too heavy and too
        # much attack surface to offer over the network, and the partner doesn't need it.
        app.include_router(visual_router(settings.max_upload_bytes), dependencies=[Depends(require_api_token)])

    # ---- API routes ----
    @app.get("/v1/health", response_model=HealthResponse, tags=["system"])
    def health() -> HealthResponse:
        """Liveness check: returns {"status": "ok"} if the server is up."""
        return HealthResponse()

    @app.post("/v1/analyses", status_code=202, response_model=AnalysisCreated, responses=_ERROR_RESPONSES,
              dependencies=[Depends(require_api_token)], tags=["analyses"])
    def create_analysis(
        file: UploadFile = File(..., description="One .eml file, at most 10 MB."),
        snapshot: str | None = Form(default=None, max_length=_SNAPSHOT_MAX_CHARS,
                                    description="Optional: the extension's snapshot of this message "
                                                "as displayed (JSON, see app/visual/models.py)."),
        screenshot: UploadFile | None = File(default=None,
                                             description="Optional: PNG or JPEG of the message body, at most "
                                                         "6 MB. Needs a snapshot."),
        repo: AnalysisRepository = Depends(get_repo),
        runner: JobRunner = Depends(get_job_runner),
    ) -> AnalysisCreated:
        """Upload one .eml file. Returns 202 with the new analysis id; poll GET /v1/analyses/{id}.

        With a snapshot (and optionally a screenshot) from the Chrome extension, the
        visual checks run too and their findings join the evidence the judge sees.

        A plain ``def`` (not ``async def``): the database calls block, and FastAPI
        runs ``def`` routes in a worker thread so they don't freeze the server.
        """
        name = (file.filename or "").lower()
        if not name.endswith(".eml") and file.content_type != "message/rfc822":
            raise ApiError(415, "unsupported_file_type")
        raw = file.file.read(settings.max_upload_bytes + 1)  # read at most one byte past the limit
        if len(raw) > settings.max_upload_bytes:
            raise ApiError(413, "file_too_large",
                           f"The file is larger than {settings.max_upload_bytes // (1024 * 1024)} MB.")
        if not raw.strip():
            raise ApiError(400, "empty_file")
        visual = visual_capture_from_upload(raw, snapshot, screenshot)
        delete_expired(repo)
        analysis_id = str(uuid.uuid4())
        with admission:
            if repo.count_unfinished() >= settings.max_pending_analyses:
                raise ApiError(429, "too_busy", headers={"Retry-After": "60"})
            repo.create(analysis_id)
        runner.submit(analysis_id, raw, visual=visual)
        logger.info("analysis %s queued (%d bytes)", analysis_id, len(raw))
        return AnalysisCreated(id=analysis_id, status="queued")

    @app.get("/v1/analyses/{analysis_id}", response_model=AnalysisView, response_model_exclude_none=True,
             responses=_ERROR_RESPONSES, dependencies=[Depends(require_api_token)], tags=["analyses"])
    def get_analysis(analysis_id: str, repo: AnalysisRepository = Depends(get_repo)) -> AnalysisView:
        """Current status of an analysis; includes "evidence" and "report" once available."""
        view = repo.get(analysis_id) if _UUID.match(analysis_id) else None
        if view is None:
            raise ApiError(404, "not_found", "No analysis with this id exists.")
        return view

    # ---- optional local test page (local mode only) ----
    # frontend/ is not in the shared repository, so a fresh clone has no such
    # folder. StaticFiles refuses to start on a missing folder, so mount it only
    # when it is really there; the API works the same either way.
    # In remote mode "/" is not served at all: it would only lead to the hidden docs.
    if not settings.remote_mode:
        if (frontend_dir / "index.html").is_file():
            @app.get("/", include_in_schema=False)
            def index() -> FileResponse:
                return FileResponse(frontend_dir / "index.html")

            app.mount("/static", StaticFiles(directory=frontend_dir), name="static")
        else:
            @app.get("/", include_in_schema=False)
            def index_without_frontend() -> RedirectResponse:
                # A friendlier landing than a 404: the built-in page for trying the API.
                return RedirectResponse("/docs")
    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    # 127.0.0.1 = reachable only from this PC. To share it with a partner, keep this and
    # let Tailscale forward to it (README, "Sharing the server with a partner").
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000)
