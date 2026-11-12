"""The building blocks every detector shares: ``Finding`` and ``DetectorContext``.

Where this sits in the pipeline: step 2. Each detector is a plain function
``detect(email, ctx) -> list[Finding]``. A Finding is an evidence row without
an id; ``evidence.py`` (step 3) numbers the findings E01, E02, ... and
sanitizes their excerpts.

Rules every detector follows:
- ``summary`` is written from a fixed template by our code. It may contain
  numbers and words from OUR lists (brand names, check names), but never text
  copied from the email. Email text goes ONLY in ``excerpt``.
- Report passing checks too (result "pass"): the judge needs both sides.
- No network access, except the DNS detector when OFFLINE_MODE=false.
"""

from collections.abc import Callable
from dataclasses import dataclass

from app.config import Settings
from app.models import Category, CheckResult, Severity
from app.parsing import ParsedEmail

# Looks up the TXT records of a DNS name. Returns [] if the name has none.
# Raises an exception if the lookup itself failed (timeout, no network).
TxtResolver = Callable[[str], list[str]]


@dataclass(frozen=True)
class Finding:
    """One detector result, before it gets an evidence id.

    Example:
        >>> Finding("external", "dmarc", "fail", "high", 0.9, "DMARC failed.", "header:Authentication-Results")
    """

    category: Category
    check: str
    result: CheckResult
    severity: Severity
    confidence: float
    summary: str  # our own template text, never email text
    location: str  # e.g. "header:From", "body:html", "attachments"
    excerpt: str | None = None  # RAW email text; evidence.py sanitizes and shortens it


@dataclass(frozen=True)
class DetectorContext:
    """Settings the detectors need, plus injectable services for tests.

    Attributes:
        offline_mode: When True, no detector touches the network.
        resolve_txt: DNS TXT lookup function. None = the real dnspython lookup.
        dns_timeout_seconds: Per-lookup timeout for the real resolver.
    """

    offline_mode: bool = True
    resolve_txt: TxtResolver | None = None
    dns_timeout_seconds: float = 3.0

    @classmethod
    def from_settings(cls, settings: Settings) -> "DetectorContext":
        """Build the context from application settings."""
        return cls(offline_mode=settings.offline_mode, dns_timeout_seconds=settings.dns_timeout_seconds)


Detector = Callable[[ParsedEmail, DetectorContext], list[Finding]]
