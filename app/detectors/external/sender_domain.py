"""Detector: what kind of address sent the email.

Where this sits: external detector. Not in the original plan; added because
the example phishing set showed it clearly. Organizations send from their own
domain. Free webmail is normal for individuals (so only "info"). Shared
tenant domains like "x.onmicrosoft.com" are free Microsoft 365 trial
addresses that anyone can create; real companies rarely send from them, but
spammers and phishers often do.
"""

from app.detectors.base import DetectorContext, Finding
from app.detectors.domains import FREEMAIL, SHARED_TENANT_DOMAINS, org_domain
from app.parsing import ParsedEmail

CHECK = "sender_domain_type"
LOCATION = "header:From"


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Classify the From domain: missing (fail), shared tenant (warn), free webmail (info), own domain (pass).

    Example:
        >>> from app.parsing import ParsedEmail, Address
        >>> email = ParsedEmail(sender=Address("", "a@shop.onmicrosoft.com", "shop.onmicrosoft.com"))
        >>> detect(email, DetectorContext())[0].result
        'warn'
    """
    if not email.sender or not email.sender.domain:
        return [Finding("external", CHECK, "fail", "medium", 0.8,
                        "The From header has no usable email address.", LOCATION,
                        email.sender.display_name if email.sender else None)]
    org = org_domain(email.sender.domain)
    if org in SHARED_TENANT_DOMAINS:
        return [Finding("external", CHECK, "warn", "medium", 0.75,
                        "The sender uses a free Microsoft 365 tenant address (onmicrosoft.com) instead of an "
                        "organization's own domain.", LOCATION, email.sender.domain)]
    if org in FREEMAIL:
        return [Finding("external", CHECK, "info", "low", 0.8,
                        "The sender uses a free webmail account.", LOCATION, email.sender.domain)]
    return [Finding("external", CHECK, "pass", "low", 0.6,
                    "The sender uses its own domain rather than a free or shared one.", LOCATION)]
