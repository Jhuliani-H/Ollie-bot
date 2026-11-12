"""Detector: look-alike domains (typos and brand add-ons).

Where this sits: external detector. Two common tricks with plain ASCII names:
- typosquatting: one or two letters off ("paypa1.com", "micros0ft.com"),
  measured with edit distance;
- combosquatting: the brand plus extra words ("paypal-security.example").

A domain that CONTAINS the brand is never called a typo (that's the second
case), and a brand's real domains are never flagged. Shared tenant domains
(x.onmicrosoft.com) belong to Microsoft and are handled by sender_domain.py.
"""

from app.detectors.base import DetectorContext, Finding
from app.detectors.domains import (
    PROTECTED_BRANDS,
    SHARED_TENANT_DOMAINS,
    brand_owns,
    edit_distance,
    org_domain,
    url_host,
)
from app.parsing import ParsedEmail

CHECK = "lookalike_domain"


def classify(domain: str) -> tuple[str, str] | None:
    """Return ("typo" | "combo", brand) if the domain imitates a protected brand, else None.

    Example:
        >>> classify("paypa1.com"), classify("paypal-security.example"), classify("paypal.com")
        (('typo', 'paypal'), ('combo', 'paypal'), None)
    """
    org = org_domain(domain)
    if not org or org in SHARED_TENANT_DOMAINS:
        return None
    label = org.split(".")[0]
    for brand in PROTECTED_BRANDS:
        if len(brand) < 5 or brand_owns(brand, org):
            continue  # short brands ("ups", "dhl") give too many accidental near-misses
        if brand in label:
            if label != brand:
                return "combo", brand
            continue  # e.g. "paypal.example" = brand name on a foreign TLD; not a typo either
        allowed = 1 if len(brand) < 7 else 2
        if 0 < edit_distance(label, brand) <= allowed:
            return "typo", brand
    return None


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Check sender domains (From, Reply-To) and link domains against the protected brands.

    Example:
        >>> from app.parsing import ParsedEmail, Address
        >>> email = ParsedEmail(sender=Address("", "a@rnicrosoft.com", "rnicrosoft.com"))
        >>> detect(email, DetectorContext())[0].severity
        'critical'
    """
    rows: list[Finding] = []
    for address in (email.sender, email.reply_to):
        if not address or not address.domain:
            continue
        match = classify(address.domain)
        if match:
            kind, brand = match
            if kind == "typo":
                rows.append(Finding("external", CHECK, "fail", "critical", 0.85,
                                    f"The sender's domain is a near-miss spelling of '{brand}'.",
                                    "header:From", address.domain))
            else:
                rows.append(Finding("external", CHECK, "warn", "medium", 0.65,
                                    f"The sender's domain adds extra words to the brand name '{brand}' "
                                    "but is not owned by that brand.", "header:From", address.domain))
            break
    if not rows:
        rows.append(Finding("external", CHECK, "pass", "low", 0.8,
                            "The sender's domain is not a look-alike of a protected brand.", "header:From"))

    for link in email.links:
        host = url_host(link.href)
        match = classify(host) if host else None
        if match and match[0] == "typo":
            rows.append(Finding("external", CHECK, "fail", "high", 0.8,
                                f"A link points to a near-miss spelling of '{match[1]}'.", "body:links", host))
            break
    return rows
