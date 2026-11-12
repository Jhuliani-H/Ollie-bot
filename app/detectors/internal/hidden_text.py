"""Detector: hidden HTML text.

Where this sits: internal detector. Uses the hidden-text segments the parser
found (display:none, zero font size, same color as the background, moved
off-screen, ...). A short hidden line is normal: newsletters use one as the
inbox "preview" text. Thousands of hidden characters are not: that is filler
meant to confuse spam filters, or text aimed at AI readers.
"""

from app.detectors.base import DetectorContext, Finding
from app.parsing import ParsedEmail

CHECK = "hidden_html_text"
PREVIEW_TEXT_LIMIT = 300  # hidden characters still typical of a preview line
LARGE_HIDDEN_TEXT = 5000


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Grade hidden text by volume: preview-sized (info), medium (warn), large (fail).

    Example:
        >>> from app.parsing import ParsedEmail, HiddenText
        >>> detect(ParsedEmail(has_html=True, hidden_text=[HiddenText("display:none", "x" * 6000)]),
        ...        DetectorContext())[0].severity
        'high'
    """
    if not email.has_html:
        return [Finding("internal", CHECK, "pass", "low", 0.9,
                        "There is no HTML body, so no text can be hidden with styling.", "body:html")]
    hidden_chars = sum(len(segment.text.strip()) for segment in email.hidden_text)
    if hidden_chars == 0:
        return [Finding("internal", CHECK, "pass", "low", 0.9,
                        "No text in the HTML is hidden from the reader.", "body:html")]

    # The reasons come from the parser's fixed list, so they are safe in a summary.
    reasons = ", ".join(sorted({segment.reason for segment in email.hidden_text}))
    sample = next(segment.text.strip() for segment in email.hidden_text if segment.text.strip())
    if hidden_chars >= LARGE_HIDDEN_TEXT:
        return [Finding("internal", CHECK, "fail", "high", 0.9,
                        f"{hidden_chars} characters of text are hidden from the reader ({reasons}). "
                        "Large hidden blocks are used to confuse spam filters.", "body:html", sample)]
    if hidden_chars > PREVIEW_TEXT_LIMIT:
        return [Finding("internal", CHECK, "warn", "medium", 0.7,
                        f"{hidden_chars} characters of text are hidden from the reader ({reasons}).",
                        "body:html", sample)]
    return [Finding("internal", CHECK, "info", "low", 0.7,
                    f"{hidden_chars} characters are hidden ({reasons}), about the size of an inbox preview line.",
                    "body:html", sample)]
