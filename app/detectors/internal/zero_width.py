"""Detector: zero-width (invisible) characters.

Where this sits: internal detector (email content). Attackers put invisible
characters inside words ("pass\u200bword") so keyword filters don't match,
while the reader sees a normal word. Marketing templates also use them, but
as spacing between words, not inside them, so the two cases score differently.
"""

import re

from app.detectors.base import DetectorContext, Finding
from app.detectors.unicode_tools import WORD_SPLITTERS, ZERO_WIDTH, is_invisible
from app.parsing import ParsedEmail

CHECK = "zero_width_chars"
_INSIDE_WORD = re.compile("[A-Za-z][" + "".join(sorted(WORD_SPLITTERS)) + "]+[A-Za-z]")


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Flag zero-width characters in the subject/sender name (high) or inside body words (high).

    Example:
        >>> from app.parsing import ParsedEmail
        >>> detect(ParsedEmail(subject="Acc\\u200bount locked"), DetectorContext())[0].result
        'fail'
    """
    sender_name = email.sender.display_name if email.sender else ""
    header_text = email.subject + " | " + sender_name
    # In headers, count every invisible character (variation selectors and tags too):
    # a subject or sender name has no reason to contain any.
    in_header = sum(is_invisible(ch) for ch in header_text)
    if in_header:
        return [Finding("internal", CHECK, "fail", "high", 0.9,
                        f"Found {in_header} invisible character(s) in the subject or sender name.",
                        "header:Subject", header_text)]

    body = email.text + "\n" + email.html_visible_text
    inside = _INSIDE_WORD.findall(body)
    if inside:
        match = _INSIDE_WORD.search(body)
        start = max(0, match.start() - 30) if match else 0
        return [Finding("internal", CHECK, "fail", "high", 0.85,
                        f"Found {len(inside)} word(s) split by invisible zero-width characters, "
                        "which hides the words from keyword filters.", "body:text", body[start:start + 80])]

    elsewhere = sum(ch in ZERO_WIDTH for ch in body) + sum(ch in ZERO_WIDTH for h in email.hidden_text for ch in h.text)
    if elsewhere:
        return [Finding("internal", CHECK, "info", "low", 0.7,
                        f"Found {elsewhere} zero-width character(s) used as spacing between words, "
                        "as some email templates do; none split a word.", "body:text")]
    return [Finding("internal", CHECK, "pass", "low", 0.95,
                    "No invisible zero-width characters were found.", "body:text")]
