"""Runs every detector on a ParsedEmail, in a fixed order.

Where this sits in the pipeline: step 2, between the parser and evidence.py.
To add a detector: write ``detect(email, ctx)`` in a new file under
internal/ or external/ and add it to ``DETECTORS`` below.

One crashing detector must not sink the whole analysis: its error becomes an
"unavailable" row (so the judge knows the check didn't run) and only the
exception TYPE is logged, because exception messages can contain email text.
"""

import logging
import time

from app.detectors.base import Detector, DetectorContext, Finding
from app.detectors.external import (
    authentication,
    display_name,
    dns_records,
    idn_homograph,
    lookalike,
    sender_domain,
    sender_mismatch,
    url_tricks,
)
from app.detectors.internal import (
    attachments,
    bidi,
    hidden_text,
    homoglyphs,
    link_mismatch,
    prompt_injection,
    social_engineering,
    structure,
    zero_width,
)
from app.models import Category
from app.parsing import ParsedEmail

logger = logging.getLogger(__name__)

# (category, name used if the detector crashes, function). External first, then internal.
DETECTORS: list[tuple[Category, str, Detector]] = [
    ("external", "authentication", authentication.detect),
    ("external", "dns_records", dns_records.detect),
    ("external", "sender_domain_type", sender_domain.detect),
    ("external", "sender_mismatch", sender_mismatch.detect),
    ("external", "display_name_brand", display_name.detect),
    ("external", "idn_homograph", idn_homograph.detect),
    ("external", "lookalike_domain", lookalike.detect),
    ("external", "url_tricks", url_tricks.detect),
    ("internal", "prompt_injection", prompt_injection.detect),
    ("internal", "hidden_html_text", hidden_text.detect),
    ("internal", "zero_width_chars", zero_width.detect),
    ("internal", "bidi_control_chars", bidi.detect),
    ("internal", "homoglyph_words", homoglyphs.detect),
    ("internal", "social_engineering", social_engineering.detect),
    ("internal", "link_text_mismatch", link_mismatch.detect),
    ("internal", "attachment_tricks", attachments.detect),
    ("internal", "mime_structure", structure.detect),
]


def run_detectors(email: ParsedEmail, ctx: DetectorContext | None = None) -> list[Finding]:
    """Run all detectors and return their findings in order.

    Args:
        email: The parsed email.
        ctx: Detector settings; defaults to offline mode with no DNS.

    Returns:
        All findings, pass rows included.

    Example:
        >>> from app.parsing import parse_email
        >>> findings = run_detectors(parse_email(b"From: a@example.com\\r\\nSubject: hi\\r\\n\\r\\nhello"))
        >>> any(f.check == "spf" for f in findings)
        True
    """
    ctx = ctx or DetectorContext()
    findings: list[Finding] = []
    for category, name, detect in DETECTORS:
        start = time.perf_counter()
        try:
            findings.extend(detect(email, ctx))
        except Exception as exc:  # isolate failures: one broken check must not stop the others
            logger.warning("detector %s crashed: %s", name, type(exc).__name__)
            findings.append(Finding(category, name, "unavailable", "low", 1.0,
                                    "This check failed to run because of an internal error.", "detector"))
        elapsed_ms = (time.perf_counter() - start) * 1000
        if elapsed_ms > 500:
            logger.info("detector %s was slow: %d ms", name, elapsed_ms)
    return findings
