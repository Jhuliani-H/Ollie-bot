"""The analysis pipeline: raw .eml bytes -> parse -> detect -> evidence -> judge -> report.

Where this sits: called by the background job (jobs.py) for every upload,
and by scripts/try_eml.py on the example files, so both run the exact same
steps. Not in the original layout; added so that this orchestration lives in
one place instead of inside the API code.

- ``analyze_email`` is the pure pipeline: no database, easy to test.
- ``run_analysis_job`` wraps it for the API: status updates, storage, and
  turning every failure into a safe error code.

Logging rule: only analysis ids, counts, timings and our own verdicts are
logged. Never email text, addresses, or excerpts.
"""

import hashlib
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass

from app.visual.models import VisualSnapshot
from app.visual.checker import OCRResult, compare_view
from app.db import AnalysisRepository
from app.detectors import DetectorContext, run_detectors
from app.evidence import build_evidence, rule_score
from app.judge import JudgeError, LLMClient, LLMError, run_judge
from app.models import AnalysisStatus, EvidenceRow, Report
from app.parsing import DEFAULT_LIMITS, ParseError, ParseLimits, parse_email

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AnalysisResult:
    """Everything one analysis produces."""

    evidence: list[EvidenceRow]
    rule_score: int
    report: Report


class AnalysisFailed(Exception):
    """The analysis could not finish. ``code`` is one of the codes in app/errors.py."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def analyze_email(
    raw: bytes,
    client: LLMClient,
    ctx: DetectorContext | None = None,
    limits: ParseLimits = DEFAULT_LIMITS,
    on_status: Callable[[AnalysisStatus], None] | None = None,
    on_evidence: Callable[[list[EvidenceRow]], None] | None = None,
    visual_snapshot: VisualSnapshot | None = None,
    visual_ocr: OCRResult | None = None,
) -> AnalysisResult:
    """Run the whole pipeline on one email.

    Args:
        raw: The .eml bytes. Used for parsing only, then dropped.
        client: The LLM judge's provider adapter.
        ctx: Detector settings (offline mode, DNS resolver).
        limits: Parser safety limits.
        on_status: Called with "parsing", "analyzing", "judging" as each step starts.
        on_evidence: Called with the evidence table as soon as it exists.
        visual_snapshot: Optional client capture bound to raw bytes by SHA-256.
        visual_ocr: Optional local OCR result for that capture; never sent directly to the judge.

    Returns:
        The evidence, rule score and final report.

    Raises:
        AnalysisFailed: with a safe error code.

    Example:
        >>> from app.judge.mock import MockLLMClient
        >>> result = analyze_email(b"From: a@example.com\\r\\nSubject: Hi\\r\\n\\r\\nHello", MockLLMClient())
        >>> result.report.verdict
        'likely_legitimate'
    """
    notify = on_status or (lambda status: None)

    notify("parsing")
    try:
        email = parse_email(raw, limits)
    except ParseError as exc:
        raise AnalysisFailed(exc.code) from exc

    notify("analyzing")
    findings = run_detectors(email, ctx)
    if visual_snapshot is not None:
        if hashlib.sha256(raw).hexdigest() != visual_snapshot.raw_sha256:
            raise AnalysisFailed("invalid_request")
        findings.extend(compare_view(email, visual_snapshot, visual_ocr))
    evidence = build_evidence(findings)
    score = rule_score(evidence)
    if on_evidence:
        on_evidence(evidence)

    notify("judging")
    try:
        report = run_judge(evidence, score, client)
    except LLMError as exc:
        raise AnalysisFailed("llm_unavailable") from exc
    except JudgeError as exc:
        raise AnalysisFailed("judge_invalid_output") from exc
    return AnalysisResult(evidence=evidence, rule_score=score, report=report)


def run_analysis_job(
    analysis_id: str,
    raw: bytes,
    *,
    repo: AnalysisRepository,
    client: LLMClient,
    ctx: DetectorContext,
    limits: ParseLimits = DEFAULT_LIMITS,
) -> None:
    """Background job for one upload: run the pipeline and store every step's outcome.

    Never raises: any failure ends as status "failed" with an error code.
    """
    start = time.perf_counter()
    step_start = start

    def on_status(status: AnalysisStatus) -> None:
        nonlocal step_start
        now = time.perf_counter()
        logger.info("analysis %s -> %s (previous step %d ms)", analysis_id, status, (now - step_start) * 1000)
        step_start = now
        repo.set_status(analysis_id, status)

    try:
        result = analyze_email(raw, client, ctx, limits, on_status=on_status,
                               on_evidence=lambda rows: repo.save_evidence(analysis_id, rows))
        repo.save_report(analysis_id, result.report)
        logger.info("analysis %s done: verdict=%s rule_score=%d rows=%d total=%d ms", analysis_id,
                    result.report.verdict, result.rule_score, len(result.evidence),
                    (time.perf_counter() - start) * 1000)
    except AnalysisFailed as exc:
        logger.warning("analysis %s failed: %s", analysis_id, exc.code)
        repo.mark_failed(analysis_id, exc.code)
    except Exception as exc:  # last resort; log only the type, the message could contain email text
        logger.error("analysis %s crashed: %s", analysis_id, type(exc).__name__)
        try:
            repo.mark_failed(analysis_id, "internal_error")
        except Exception as db_exc:  # the database itself is broken; nothing more we can do
            logger.error("analysis %s could not be marked failed: %s", analysis_id, type(db_exc).__name__)
