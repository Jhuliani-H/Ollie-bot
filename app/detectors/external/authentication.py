"""Detector: SPF, DKIM and DMARC results from the Authentication-Results header.

Where this sits: external detector. When an email arrives, the receiving mail
server checks it and writes the outcome into an Authentication-Results header:
- SPF: was the sending server allowed to send for the envelope domain?
- DKIM: does the cryptographic signature verify (content not altered)?
- DMARC: do SPF/DKIM pass for the domain shown in From, and what is its policy?

SECURITY: only the TOP-MOST Authentication-Results header is trusted. It was
added last, by the receiving server. Headers further down could have been
written by the sender to fake a "pass". If there is no Authentication-Results
header, the top-most Received-SPF header is used for SPF only.
"""

import re

from app.detectors.base import DetectorContext, Finding
from app.parsing import ParsedEmail

LOCATION = "header:Authentication-Results"
_RESULT = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_FAIL_SEVERITY = {"spf": "medium", "dkim": "medium", "dmarc": "high"}
_NONE_SUMMARY = {
    "spf": "The sender's domain publishes no SPF record.",
    "dkim": "The message is not DKIM-signed.",
    "dmarc": "The sender's domain publishes no DMARC policy.",
}


def _results(header: str) -> dict[str, list[str]]:
    """Every mechanism=result pair in one header, e.g. {"spf": ["pass"], "dkim": ["fail", "pass"]}."""
    found: dict[str, list[str]] = {}
    for mechanism, value in _RESULT.findall(header):
        found.setdefault(mechanism.lower(), []).append(value.lower())
    return found


def _row(mechanism: str, value: str | None, location: str) -> Finding:
    """Map one result keyword to an evidence row."""
    name = mechanism.upper()
    if value is None:
        return Finding("external", mechanism, "unavailable", "low", 1.0,
                       f"No {name} result was recorded by the receiving server, so this check could not run.",
                       location)
    if value == "pass":
        return Finding("external", mechanism, "pass", "low", 0.9, f"{name} passed.", location)
    if value in ("fail", "hardfail"):
        return Finding("external", mechanism, "fail", _FAIL_SEVERITY[mechanism], 0.9, f"{name} failed.", location)
    if value == "softfail":
        return Finding("external", mechanism, "warn", "medium", 0.8,
                       "SPF soft-failed: the sending server is not clearly authorized for this domain.", location)
    if value == "none":
        return Finding("external", mechanism, "warn", "low", 0.8, _NONE_SUMMARY[mechanism], location)
    if value == "bestguesspass":
        return Finding("external", mechanism, "info", "low", 0.6,
                       "The domain publishes no DMARC policy, but the message would have passed one.", location)
    if value in ("temperror", "permerror"):
        return Finding("external", mechanism, "warn", "low", 0.6,
                       f"{name} could not be evaluated because of an error.", location)
    return Finding("external", mechanism, "info", "low", 0.6, f"{name} returned a neutral result.", location)


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Return exactly three rows: spf, dkim, dmarc.

    Example:
        >>> from app.parsing import ParsedEmail
        >>> email = ParsedEmail(authentication_results=["mx.example; spf=pass; dkim=fail; dmarc=fail"])
        >>> [f.result for f in detect(email, DetectorContext())]
        ['pass', 'fail', 'fail']
    """
    top = email.authentication_results[0] if email.authentication_results else ""
    found = _results(top)
    rows = []
    for mechanism in ("spf", "dkim", "dmarc"):
        values = found.get(mechanism, [])
        location = LOCATION
        if mechanism == "spf" and not values and email.received_spf:
            # Fallback: Received-SPF starts with the result word, e.g. "Pass (mx.example: ...)".
            first_word = email.received_spf[0].strip().split(" ", 1)[0].lower()
            values = [first_word] if first_word.isalpha() else []
            location = "header:Received-SPF"
        # A message can carry several DKIM signatures; one valid signature shows the
        # content was not altered (DMARC separately checks it matches the From domain).
        value = ("pass" if mechanism == "dkim" and "pass" in values else values[0]) if values else None
        rows.append(_row(mechanism, value, location))
    return rows
