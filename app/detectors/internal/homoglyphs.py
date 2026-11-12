"""Detector: homoglyphs (words mixing Latin letters with Cyrillic or Greek look-alikes).

Where this sits: internal detector. "P\u0430ypal" with a Cyrillic "а" looks
identical to "Paypal" but doesn't match filters or search. Normal Russian or
Greek text is fine: only a single word that MIXES alphabets is suspicious.
"""

import re

from app.detectors.base import DetectorContext, Finding
from app.detectors.unicode_tools import is_mixed_script, strip_invisible
from app.parsing import ParsedEmail

CHECK = "homoglyph_words"
_WORD = re.compile(r"\w+")


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Flag mixed-script words in the subject, sender name, or visible body text.

    Example:
        >>> from app.parsing import ParsedEmail
        >>> detect(ParsedEmail(subject="Verify your P\u0430ypal account"), DetectorContext())[0].result
        'fail'
    """
    sender_name = email.sender.display_name if email.sender else ""
    places = [("header:Subject", email.subject + " " + sender_name),
              ("body:text", email.text + "\n" + email.html_visible_text)]
    for location, text in places:
        # Invisible characters between letters would split "C\u043e\u0456nbase" into pieces and hide the mix.
        # Fast path: a plain-ASCII word can't mix alphabets, so only non-ASCII words are checked.
        words = _WORD.findall(strip_invisible(text)) if not text.isascii() else []
        mixed = [word for word in words if not word.isascii() and is_mixed_script(word)]
        if mixed:
            return [Finding("internal", CHECK, "fail", "high", 0.85,
                            f"{len(mixed)} word(s) mix Latin letters with look-alike letters from another "
                            "alphabet (Cyrillic, Greek or Armenian).",
                            location, " ".join(mixed[:5]))]
    return [Finding("internal", CHECK, "pass", "low", 0.9,
                    "No words mix Latin letters with look-alike letters from other alphabets.", "body:text")]
