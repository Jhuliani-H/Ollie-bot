"""Detector: live DNS lookups of the sender's SPF and DMARC records.

Where this sits: external detector, and the ONLY one that may use the
network, and only when OFFLINE_MODE=false. With OFFLINE_MODE=true (the
default) it returns a single "unavailable" row and touches nothing.

Why offline is the default: looking up an attacker's domain sends a DNS query
to servers the attacker may control, which can tell them their email is being
examined. Note this detector does DNS lookups only; it never fetches a URL.
"""

import logging

from app.detectors.base import DetectorContext, Finding, TxtResolver
from app.detectors.domains import org_domain
from app.parsing import ParsedEmail

logger = logging.getLogger(__name__)
LOCATION = "dns"


def dnspython_resolver(timeout_seconds: float) -> TxtResolver:
    """Build a TXT lookup function using dnspython (imported only when needed)."""
    import dns.exception
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout_seconds

    def resolve(name: str) -> list[str]:
        try:
            answer = resolver.resolve(name, "TXT")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []  # the name exists without TXT records, or doesn't exist: "no record"
        except dns.exception.DNSException as exc:
            raise RuntimeError("DNS lookup failed") from exc
        return [b"".join(record.strings).decode("utf-8", errors="replace") for record in answer]

    return resolve


def _lookup(resolve: TxtResolver, name: str) -> list[str] | None:
    """TXT records for ``name``, or None if the lookup failed."""
    try:
        return resolve(name)
    except Exception as exc:  # timeout, no network, ...: report "unavailable", never crash
        logger.info("dns lookup failed: %s", type(exc).__name__)
        return None


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Check that the From domain publishes SPF and DMARC records (online mode only).

    Example:
        >>> from app.parsing import ParsedEmail
        >>> detect(ParsedEmail(), DetectorContext(offline_mode=True))[0].result
        'unavailable'
    """
    if ctx.offline_mode:
        return [Finding("external", "dns_records", "unavailable", "low", 1.0,
                        "Live DNS lookups of SPF and DMARC records are turned off (offline mode).", LOCATION)]
    domain = email.sender.domain if email.sender else ""
    if not domain:
        return [Finding("external", "dns_records", "unavailable", "low", 1.0,
                        "There is no sender domain to look up in DNS.", LOCATION)]

    resolve = ctx.resolve_txt or dnspython_resolver(ctx.dns_timeout_seconds)
    rows: list[Finding] = []

    spf_records = _lookup(resolve, domain)
    if spf_records is None:
        rows.append(Finding("external", "spf_record", "unavailable", "low", 1.0,
                            "The DNS lookup for the sender's SPF record failed.", LOCATION))
    elif any(record.lower().startswith("v=spf1") for record in spf_records):
        rows.append(Finding("external", "spf_record", "pass", "low", 0.8,
                            "The sender's domain publishes an SPF record in DNS.", LOCATION))
    else:
        rows.append(Finding("external", "spf_record", "warn", "low", 0.8,
                            "The sender's domain publishes no SPF record in DNS.", LOCATION))

    dmarc_records = _lookup(resolve, f"_dmarc.{org_domain(domain)}")
    policy = next((r for r in dmarc_records or [] if r.lower().startswith("v=dmarc1")), None)
    if dmarc_records is None:
        rows.append(Finding("external", "dmarc_record", "unavailable", "low", 1.0,
                            "The DNS lookup for the sender's DMARC policy failed.", LOCATION))
    elif policy is None:
        rows.append(Finding("external", "dmarc_record", "warn", "low", 0.8,
                            "The sender's domain publishes no DMARC policy in DNS.", LOCATION))
    elif "p=reject" in policy.lower().replace(" ", "") or "p=quarantine" in policy.lower().replace(" ", ""):
        rows.append(Finding("external", "dmarc_record", "pass", "low", 0.8,
                            "The sender's domain publishes an enforcing DMARC policy.", LOCATION))
    else:
        rows.append(Finding("external", "dmarc_record", "info", "low", 0.7,
                            "The sender's domain publishes a DMARC policy that only monitors (p=none).", LOCATION))
    return rows
