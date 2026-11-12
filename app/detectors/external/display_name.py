"""Detector: the sender's display name claims a brand or an address it doesn't own.

Where this sits: external detector. Most mail apps show only the display
name ("PayPal Security"), not the address behind it. Two tricks:
- the name mentions a protected brand, but the address is on another domain;
- the name itself LOOKS like an email address ("service@paypal.com") that
  differs from the real one.

Brand words also appear innocently ("Apple Core" newsletter), so a brand
alone is a warning; a brand plus a department word ("Security", "Billing",
"Support", ...) is a failure, because that is how impersonation reads.
"""

import re
import unicodedata

from app.detectors.base import DetectorContext, Finding
from app.detectors.domains import PROTECTED_BRANDS, brand_owns, org_domain
from app.detectors.unicode_tools import skeleton
from app.parsing import ParsedEmail

CHECK = "display_name_brand"
LOCATION = "header:From"
_DEPARTMENT_WORDS = {"security", "support", "account", "accounts", "billing", "service", "services", "team", "teams",
                     "notice", "alert", "alerts", "verification", "customer", "help", "helpdesk", "wallet",
                     "payment", "payments", "admin", "notification", "update", "center", "centre", "official"}
_EMAIL_IN_NAME = re.compile(r"[\w.+-]+@((?:[\w-]+\.)+[a-z]{2,})", re.IGNORECASE)


def _claimed_brand(display_name: str) -> str | None:
    """A protected brand mentioned in the display name, matching look-alike letters too."""
    normalized = skeleton(unicodedata.normalize("NFKC", display_name))
    words = set(re.findall(r"[a-z0-9]+", normalized))
    compact = re.sub(r"[^a-z0-9]", "", normalized)
    for brand in PROTECTED_BRANDS:
        # Short brands must be a whole word ("ups" must not match "groups");
        # longer ones may be split by spaces ("Meta Mask" -> "metamask").
        if brand in words or (len(brand) >= 6 and brand in compact):
            return brand
    return None


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Return a display_name_brand row, plus a display_name_address row if the name contains another address.

    Example:
        >>> from app.parsing import ParsedEmail, Address
        >>> email = ParsedEmail(sender=Address("PayPal Security", "x@mailer.example", "mailer.example"))
        >>> detect(email, DetectorContext())[0].result
        'fail'
    """
    if not email.sender or not email.sender.display_name:
        return [Finding("external", CHECK, "pass", "low", 0.6,
                        "The sender has no display name that could claim another identity.", LOCATION)]
    name, domain = email.sender.display_name, email.sender.domain
    rows: list[Finding] = []

    shown = _EMAIL_IN_NAME.search(name)
    if shown and domain and org_domain(shown.group(1)) != org_domain(domain):
        rows.append(Finding("external", "display_name_address", "fail", "high", 0.9,
                            "The sender's name shows an email address on a different domain than the real one.",
                            LOCATION, f"Display name: {name} | real domain: {domain}"))

    brand = _claimed_brand(name)
    if brand and not brand_owns(brand, domain):
        # Words from the skeleton: invisible characters must not hide "Te<U+E0139>ams".
        words = set(re.findall(r"[a-z]+", skeleton(name)))
        if words & _DEPARTMENT_WORDS:
            rows.append(Finding("external", CHECK, "fail", "high", 0.8,
                                f"The sender's name presents itself as an official '{brand}' department, but the "
                                "address is not on that brand's domain.", LOCATION,
                                f"Display name: {name} | domain: {domain}"))
        else:
            rows.append(Finding("external", CHECK, "warn", "medium", 0.6,
                                f"The sender's name mentions the brand '{brand}', but the address is not on that "
                                "brand's domain.", LOCATION, f"Display name: {name} | domain: {domain}"))
    else:
        rows.append(Finding("external", CHECK, "pass", "low", 0.7,
                            "The sender's name does not claim a protected brand that the address contradicts.",
                            LOCATION))
    return rows
