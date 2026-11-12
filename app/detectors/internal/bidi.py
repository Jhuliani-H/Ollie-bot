"""Detector: bidirectional control characters.

Where this sits: internal detector. Unicode "right-to-left override"
characters flip how text is displayed. The classic trick is an attachment
named "invoice<U+202E>fdp.exe", shown as "invoiceexe.pdf". Plain direction
marks (LRM/RLM) are normal in Arabic or Hebrew text, so they only count as info.
"""

from app.detectors.base import DetectorContext, Finding
from app.detectors.unicode_tools import BIDI_MARKS, BIDI_OVERRIDES
from app.parsing import ParsedEmail

CHECK = "bidi_control_chars"


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Flag bidi overrides in file names (critical), headers or text (high).

    Example:
        >>> from app.parsing import ParsedEmail
        >>> detect(ParsedEmail(), DetectorContext())[0].result
        'pass'
    """
    for attachment in email.attachments:
        if any(ch in BIDI_OVERRIDES for ch in attachment.filename):
            return [Finding("internal", CHECK, "fail", "critical", 0.95,
                            "An attachment name contains a right-to-left override character that disguises "
                            "its real file type.", "attachments", attachment.filename)]

    sender_name = email.sender.display_name if email.sender else ""
    places = [
        ("header:Subject", email.subject + " " + sender_name),
        ("body:links", " ".join(link.text for link in email.links)),
        ("body:text", email.text + "\n" + email.html_visible_text),
    ]
    for location, text in places:
        count = sum(ch in BIDI_OVERRIDES for ch in text)
        if count:
            index = next(i for i, ch in enumerate(text) if ch in BIDI_OVERRIDES)
            return [Finding("internal", CHECK, "fail", "high", 0.9,
                            f"Found {count} bidirectional override character(s), which can reverse how "
                            "text is displayed.", location, text[max(0, index - 40):index + 40])]

    marks = sum(ch in BIDI_MARKS for _, text in places for ch in text)
    if marks:
        return [Finding("internal", CHECK, "info", "low", 0.7,
                        f"Found {marks} text-direction mark(s); these are normal in right-to-left languages.",
                        "body:text")]
    return [Finding("internal", CHECK, "pass", "low", 0.95,
                    "No bidirectional control characters were found.", "body:text")]
