"""Pydantic data models shared by the pipeline and the API.

Where this sits in the pipeline: detectors produce ``EvidenceRow`` objects,
the judge receives a list of them and produces a ``Report``. ``JudgeOutput``
is the exact shape we ask the LLM to return; ``Report`` is that plus fields
our own code fills in (provider, model, rule_score). The API models at the
bottom (``AnalysisCreated``, ``AnalysisView``, ``ErrorResponse``) are the JSON
shapes the HTTP endpoints return.
"""

from typing import Literal

from pydantic import BaseModel, Field

Category = Literal["internal", "external"]
CheckResult = Literal["pass", "fail", "warn", "info", "unavailable"]
Severity = Literal["low", "medium", "high", "critical"]
# The only two verdicts, for the LLM's answer and for the final report alike.
# There is no middle option: doubt is expressed through ``confidence``.
Verdict = Literal["phishing", "legitimate"]
JudgeVerdict = Verdict
Confidence = Literal["high", "medium", "low"]


class EvidenceRow(BaseModel):
    """One finding from one detector.

    Example:
        >>> EvidenceRow(id="E01", category="external", check="dmarc", result="fail",
        ...             severity="high", confidence=0.9,
        ...             summary="DMARC failed for the From domain.", location="header:Authentication-Results")
    """

    id: str = Field(pattern=r"^E\d{2,}$", description="E01, E02, ...")
    category: Category
    check: str
    result: CheckResult
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    # Written by OUR code from a template, never copied from the email.
    summary: str
    location: str
    # Sanitized text from the email. UNTRUSTED: may contain attacker-written instructions.
    excerpt: str | None = Field(default=None, max_length=200)


class Reason(BaseModel):
    """One reason behind the verdict, pointing at the evidence rows that support it."""

    text: str = Field(min_length=1, max_length=600)
    evidence_ids: list[str]


class JudgeOutput(BaseModel):
    """The JSON object the LLM must return. Unknown extra keys are ignored.

    ``verdict`` is two-way: any other answer (for example "suspicious" or
    "likely_legitimate") fails validation and triggers the judge's retry.
    """

    verdict: JudgeVerdict
    confidence: Confidence
    summary: str = Field(min_length=1, max_length=1500)
    reasons: list[Reason]
    recommended_action: str = Field(min_length=1, max_length=600)


class Report(JudgeOutput):
    """The final report returned to the frontend: the judge's output after our guardrails."""

    # Same two verdicts; the safety rule in judge.py may turn "legitimate" into "phishing".
    verdict: Verdict
    provider: str
    model: str
    rule_score: int = Field(ge=0, le=100)


# --------------------------------------------------------------------------- #
# API shapes                                                                  #
# --------------------------------------------------------------------------- #

# The life of one analysis. "done" and "failed" are final.
AnalysisStatus = Literal["queued", "parsing", "analyzing", "judging", "done", "failed"]
FINAL_STATUSES: frozenset[str] = frozenset({"done", "failed"})


class ErrorDetail(BaseModel):
    """A machine-readable code plus a human-readable message."""

    code: str
    message: str


class ErrorResponse(BaseModel):
    """Every API error has this shape: ``{"error": {"code": "...", "message": "..."}}``."""

    error: ErrorDetail


class HealthResponse(BaseModel):
    """Body of GET /v1/health."""

    status: Literal["ok"] = "ok"


class AnalysisCreated(BaseModel):
    """Body of the 202 response to POST /v1/analyses."""

    id: str
    status: AnalysisStatus


class AnalysisView(BaseModel):
    """Body of GET /v1/analyses/{id}.

    ``evidence`` appears once the detectors have run; ``report`` once the judge
    has finished (status "done"); ``error`` only when the status is "failed".
    """

    id: str
    status: AnalysisStatus
    report: Report | None = None
    evidence: list[EvidenceRow] | None = None
    error: ErrorDetail | None = None
