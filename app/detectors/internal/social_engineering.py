"""Detector: social-engineering language (urgency, threats, credential or payment requests).

Where this sits: internal detector. Phishing pressures the reader: "act within
24 hours", "your account will be suspended", "confirm your password", "update
your payment details". One category alone is common in normal mail (a
real password-reset email asks you to reset your password); several together
are a strong signal. Only VISIBLE text is scanned: pressure only works on
what the human actually reads.
"""

import re

from app.detectors.base import DetectorContext, Finding
from app.detectors.unicode_tools import strip_invisible
from app.parsing import ParsedEmail

CHECK = "social_engineering"

CATEGORIES: dict[str, re.Pattern[str]] = {
    "urgency": re.compile(
        r"\burgent(?:ly)?\b|\bimmediately\b|\bwithin\s+(?:24|48|72|twenty-four)\s+hours\b|\bact\s+now\b"
        r"|\bexpires?\s+(?:today|soon|in\s+\d+)\b|\bfinal\s+(?:notice|warning|reminder)\b|\blast\s+chance\b"
        r"|\blimited\s+time\b|\bas\s+soon\s+as\s+possible\b|\bdeadline\b", re.IGNORECASE),
    "threat": re.compile(
        r"\bsuspend(?:ed|ion)\b|\b(?:account|access|mailbox)\s+(?:has\s+been\s+|will\s+be\s+|is\s+)?"
        r"(?:locked|restricted|closed|terminated|deactivated|disabled|blocked)\b"
        r"|\bunauthori[sz]ed\s+(?:access|activity|login|sign-?in|transaction)\b|\blegal\s+action\b"
        r"|\bpermanently\s+(?:deleted|closed|lost)\b|\bunusual\s+(?:activity|sign-?in)\b", re.IGNORECASE),
    "credential request": re.compile(
        r"\bverify\s+your\s+(?:account|identity|email|information|details|login)\b"
        r"|\bconfirm\s+your\s+(?:account|identity|password|details|credentials)\b"
        r"|\b(?:enter|update|reset|confirm|validate)\s+your\s+(?:password|credentials|login)\b"
        r"|\b(?:log|sign)\s*-?in\s+to\s+(?:verify|confirm|restore|unlock)\b"
        r"|\b(?:social\s+security|ssn|one-time\s+(?:code|password))\b", re.IGNORECASE),
    "payment or reward": re.compile(
        r"\bwire\s+transfer\b|\bgift\s+cards?\b|\bbitcoin\b|\bcrypto(?:currency)?\b|\bwallet\b"
        r"|\bfree\s+spins\b|\bbonus\b|\bclaim\s+(?:your|now|it)\b|\bprize\b|\bwinner\b|\blottery\b"
        r"|\binheritance\b|\bbeneficiary\b|\bunclaimed\b|\bjackpot\b|\bcasino\b"
        r"|\bpayment\s+(?:details|information|failed|declined|overdue)\b|\bupdate\s+(?:your\s+)?billing\b"
        r"|\bbank\s+(?:account|details)\b|\binvoice\s+(?:attached|overdue)\b", re.IGNORECASE),
}


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Count how many pressure categories appear: 0 pass, 1 warn/low, 2 warn/medium, 3+ fail/high.

    Example:
        >>> from app.parsing import ParsedEmail
        >>> email = ParsedEmail(subject="URGENT", text="Your account will be suspended. Verify your account.")
        >>> detect(email, DetectorContext())[0].result
        'fail'
    """
    # Remove invisible characters first, or "pass\u200bword" would slip past our own patterns,
    # which is exactly what the attacker inserted it for.
    text = strip_invisible(email.visible_text)
    hits = {name: match.group(0) for name, pattern in CATEGORIES.items() if (match := pattern.search(text))}
    if not hits:
        return [Finding("internal", CHECK, "pass", "low", 0.7,
                        "No urgency, threat, credential-request, or payment/reward language was found.",
                        "body:text")]
    count = len(hits)
    if count >= 3:
        result, severity, confidence = "fail", "high", 0.8
    elif count == 2:
        result, severity, confidence = "warn", "medium", 0.65
    else:
        result, severity, confidence = "warn", "low", 0.5
    # The category names are ours; the matched words (email text) go in the excerpt.
    return [Finding("internal", CHECK, result, severity, confidence,
                    f"Found pressure language in {count} of {len(CATEGORIES)} categories: {', '.join(hits)}.",
                    "body:text", "; ".join(hits.values()))]
