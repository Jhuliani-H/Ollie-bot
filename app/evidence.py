"""Build the evidence table and the rule-based score.

Where this sits in the pipeline: step 3, between the detectors and the judge.
- ``build_evidence`` numbers the detector findings E01, E02, ... and makes
  every excerpt safe to store and show (see ``sanitize_excerpt``).
- ``rule_score`` is a simple, explainable 0-100 number computed only from
  the evidence. The judge sees it as one more input; the frontend shows it
  next to the verdict.
"""

import re
import unicodedata
from collections.abc import Sequence

from app.detectors.base import Finding
from app.detectors.unicode_tools import is_invisible
from app.models import EvidenceRow

EXCERPT_MAX_CHARS = 200

# Points per row, by severity. Failures count fully, warnings half, and
# everything else (pass, info, unavailable) not at all. Each is multiplied by
# the detector's confidence. Example: a high-severity failure at confidence
# 0.8 adds 25 * 0.8 = 20 points.
SEVERITY_POINTS = {"critical": 40, "high": 25, "medium": 12, "low": 4}
RESULT_FACTOR = {"fail": 1.0, "warn": 0.5}


def sanitize_excerpt(text: str | None, limit: int = EXCERPT_MAX_CHARS) -> str | None:
    """Make email text safe to store, display, and send to the judge.

    - Invisible and direction-changing characters become visible markers like
      "[U+200B]", so a reader (human or AI) can see the trick instead of being fooled by it.
    - Other control characters become spaces; runs of whitespace collapse.
    - The result is at most ``limit`` characters, ending in "…" if shortened.

    Example:
        >>> sanitize_excerpt("pass\\u200bword\\n\\n  reset")
        'pass[U+200B]word reset'
    """
    if text is None:
        return None
    # Only the start matters, and the loop below is per character: bound the work.
    head = text[: limit * 10]
    pieces: list[str] = []
    for ch in head:
        if is_invisible(ch):
            pieces.append(f"[U+{ord(ch):04X}]")
        elif unicodedata.category(ch) in ("Cc", "Zl", "Zp", "Cs", "Co"):  # controls, separators, surrogates, private use
            pieces.append(" ")
        else:
            pieces.append(ch)
    cleaned = re.sub(r"\s+", " ", "".join(pieces)).strip()
    if not cleaned:
        return None
    if len(cleaned) <= limit and len(head) == len(text):
        return cleaned
    cut = cleaned[: limit - 1]
    # Don't leave half a marker like "[U+20" at the end.
    marker_start = cut.rfind("[U+")
    if marker_start != -1 and "]" not in cut[marker_start:]:
        cut = cut[:marker_start]
    return cut.rstrip() + "…"


def build_evidence(findings: Sequence[Finding]) -> list[EvidenceRow]:
    """Turn detector findings into numbered, validated evidence rows.

    Example:
        >>> rows = build_evidence([Finding("external", "spf", "pass", "low", 0.9, "SPF passed.", "header")])
        >>> rows[0].id
        'E01'
    """
    return [
        EvidenceRow(
            id=f"E{number:02d}",
            category=finding.category,
            check=finding.check,
            result=finding.result,
            severity=finding.severity,
            confidence=round(min(max(finding.confidence, 0.0), 1.0), 2),
            summary=finding.summary,
            location=finding.location,
            excerpt=sanitize_excerpt(finding.excerpt),
        )
        for number, finding in enumerate(findings, start=1)
    ]


def rule_score(evidence: Sequence[EvidenceRow]) -> int:
    """A 0-100 suspicion score: sum of severity points x result factor x confidence, capped at 100.

    Example:
        >>> row = EvidenceRow(id="E01", category="internal", check="x", result="fail",
        ...                   severity="high", confidence=0.8, summary="s", location="l")
        >>> rule_score([row])
        20
    """
    total = sum(SEVERITY_POINTS[row.severity] * RESULT_FACTOR.get(row.result, 0.0) * row.confidence
                for row in evidence)
    return min(100, round(total))
