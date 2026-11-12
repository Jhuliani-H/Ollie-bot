"""Detector: link text vs. real destination mismatch.

Where this sits: internal detector. A link that SHOWS "www.paypal.com" but
GOES to "paypal-login.example" is one of the oldest phishing tricks.

Real newsletters often send every link through their own click-tracking
domain, so a link whose destination is the SENDER's own domain is only a
low-severity warning; any other mismatch is a high-severity failure.

Exception to the exception: the attacker controls the sender domain too. A
link that DISPLAYS a protected brand's domain ("www.paypal.com") but leads
anywhere that brand doesn't own is always a failure.
"""

import re

from app.detectors.base import DetectorContext, Finding
from app.detectors.domains import PROTECTED_BRANDS, brand_owns, org_domain, url_host
from app.parsing import ParsedEmail

CHECK = "link_text_mismatch"
# Something in the visible link text that looks like a domain or URL.
_SHOWN_DOMAIN = re.compile(r"(?:https?://)?((?:[a-z0-9-]+\.)+([a-z]{2,24}))\b", re.IGNORECASE)
# "report.pdf" in link text is a file name, not a domain.
_FILE_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif",
                    "zip", "exe", "htm", "html", "php", "asp", "aspx", "csv", "mp3", "mp4", "eml"}


def _shown_domain(text: str) -> str | None:
    """The domain a link's visible text claims, or None."""
    match = _SHOWN_DOMAIN.search(text)
    if not match or match.group(2).lower() in _FILE_EXTENSIONS:
        return None
    return match.group(1).lower()


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Compare each HTML link's shown domain with its real destination's domain.

    Example:
        >>> from app.parsing import ParsedEmail, Link
        >>> email = ParsedEmail(links=[Link("http://evil.example/x", "www.paypal.com", "html")])
        >>> detect(email, DetectorContext())[0].result
        'fail'
    """
    sender_org = org_domain(email.sender.domain) if email.sender and email.sender.domain else ""
    foreign: list[str] = []
    via_sender: list[str] = []
    checked = 0
    for link in email.links:
        if link.source != "html" or not link.href.lower().startswith(("http://", "https://")):
            continue
        shown = _shown_domain(link.text)
        real = url_host(link.href)
        if not shown or not real:
            continue
        checked += 1
        if org_domain(shown) == org_domain(real):
            continue
        description = f"shows {shown} but goes to {real}"
        shows_brand = any(brand_owns(brand, shown) for brand in PROTECTED_BRANDS)
        if sender_org and org_domain(real) == sender_org and not shows_brand:
            via_sender.append(description)
        else:
            foreign.append(description)

    if foreign:
        return [Finding("internal", CHECK, "fail", "high", 0.85,
                        f"{len(foreign)} link(s) display one web address but lead to a different domain.",
                        "body:html", foreign[0])]
    if via_sender:
        return [Finding("internal", CHECK, "warn", "low", 0.6,
                        f"{len(via_sender)} link(s) display one address but pass through the sender's own "
                        "domain first, as click-tracking does.", "body:html", via_sender[0])]
    return [Finding("internal", CHECK, "pass", "low", 0.85,
                    f"No link displays one address while leading to another ({checked} link(s) show an address).",
                    "body:html")]
