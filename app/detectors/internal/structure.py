"""Detector: MIME structure anomalies (safety limits reached, format defects).

Where this sits: internal detector. The parser stops at safety limits
(nesting depth, number of parts, text size) instead of failing. If that
happened, part of the email was NOT analyzed, and the judge must know.
Legitimate mail practically never comes close to these limits.
"""

from app.detectors.base import DetectorContext, Finding
from app.parsing import ParsedEmail

CHECK = "mime_structure"

# Our own wording for each limit name the parser can record.
_LIMIT_NAMES = {
    "mime_depth": "nesting too deep",
    "too_many_parts": "too many parts",
    "too_many_headers": "too many headers",
    "text_truncated": "text too long",
    "html_nesting": "HTML nested too deeply",
    "too_many_links": "too many links",
}


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Warn when safety limits were reached; note format defects as info.

    Example:
        >>> from app.parsing import ParsedEmail
        >>> detect(ParsedEmail(limits_hit=["mime_depth"]), DetectorContext())[0].result
        'warn'
    """
    if email.limits_hit:
        names = ", ".join(_LIMIT_NAMES.get(name, "other limit") for name in email.limits_hit)
        return [Finding("internal", CHECK, "warn", "medium", 0.8,
                        f"The email's structure reached a safety limit ({names}); the parts beyond it "
                        "were not analyzed.", "structure")]
    if email.defects:
        return [Finding("internal", CHECK, "info", "low", 0.6,
                        f"The MIME structure has {email.defects} formatting problem(s); "
                        "the readable parts were still analyzed.", "structure")]
    return [Finding("internal", CHECK, "pass", "low", 0.9,
                    "The email's structure is well-formed and was fully analyzed.", "structure")]
