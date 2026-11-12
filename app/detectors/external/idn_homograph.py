"""Detector: IDN homograph domains (international characters that imitate a brand).

Where this sits: external detector. Domains can contain non-Latin letters;
on the wire they are written in "punycode" (``xn--...``). "xn--pypal-4ve" is
"p\u0430ypal" with a Cyrillic "а": it looks exactly like paypal. We decode the
punycode, map look-alike letters to Latin (the "skeleton"), and compare the
result with the protected brands list.

Checks the sender's domains (From, Reply-To) and every link's domain.
"""

from app.detectors.base import DetectorContext, Finding
from app.detectors.domains import PROTECTED_BRANDS, to_unicode, url_host
from app.detectors.unicode_tools import is_mixed_script, skeleton
from app.parsing import ParsedEmail

CHECK = "idn_homograph"


def assess_domain(domain: str) -> tuple[str, str | None] | None:
    """Judge one domain. Returns (kind, brand) or None when it is plain ASCII.

    kind is "imitates_brand", "mixed_script" or "international".

    Example:
        >>> assess_domain("xn--pypal-4ve.example")
        ('imitates_brand', 'paypal')
    """
    decoded = to_unicode(domain.lower())
    if decoded.isascii():
        return None
    # Every real brand domain is plain ASCII, so a non-ASCII domain whose skeleton
    # contains a brand is an imitation, even if the skeleton is exactly "paypal.com".
    flat = skeleton(decoded).replace("-", "")
    for brand in PROTECTED_BRANDS:
        if len(brand) >= 4 and brand in flat:  # 3-letter brands ("ups") match too much by accident
            return "imitates_brand", brand
    if any(is_mixed_script(label) for label in decoded.split(".")):
        return "mixed_script", None
    return "international", None


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Return one row for the sender's domains and, if needed, one for link domains.

    Example:
        >>> from app.parsing import ParsedEmail, Address
        >>> email = ParsedEmail(sender=Address("", "a@xn--pypal-4ve.example", "xn--pypal-4ve.example"))
        >>> detect(email, DetectorContext())[0].severity
        'critical'
    """
    rows: list[Finding] = []
    sender_domains = [a.domain for a in (email.sender, email.reply_to) if a and a.domain]
    for domain in sender_domains:
        verdict = assess_domain(domain)
        if verdict is None:
            continue
        kind, brand = verdict
        shown = f"{domain} (displays as {to_unicode(domain)})"
        if kind == "imitates_brand":
            rows.append(Finding("external", CHECK, "fail", "critical", 0.95,
                                f"The sender's domain uses look-alike international characters to imitate "
                                f"'{brand}'.", "header:From", shown))
        elif kind == "mixed_script":
            rows.append(Finding("external", CHECK, "fail", "high", 0.85,
                                "The sender's domain mixes Latin letters with look-alike letters from another "
                                "alphabet.", "header:From", shown))
        else:
            rows.append(Finding("external", CHECK, "info", "low", 0.6,
                                "The sender's domain uses international (non-Latin) characters.",
                                "header:From", shown))
        break
    if not rows:
        rows.append(Finding("external", CHECK, "pass", "low", 0.95,
                            "The sender's domain uses plain Latin characters.", "header:From"))

    already_reported = {domain.lower() for domain in sender_domains} if rows[0].result == "fail" else set()
    for link in email.links:
        host = url_host(link.href)
        if host in already_reported:
            continue  # same domain as the sender row above; don't count it twice
        verdict = assess_domain(host) if host else None
        if verdict and verdict[0] in ("imitates_brand", "mixed_script"):
            kind, brand = verdict
            summary = (f"A link points to a domain that uses look-alike characters to imitate '{brand}'."
                       if kind == "imitates_brand"
                       else "A link points to a domain that mixes Latin letters with look-alikes.")
            rows.append(Finding("external", CHECK, "fail", "critical" if brand else "high", 0.9, summary,
                                "body:links", f"{host} (displays as {to_unicode(host)})"))
            break
    return rows
