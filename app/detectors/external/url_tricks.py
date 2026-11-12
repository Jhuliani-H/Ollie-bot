"""Detector: URL tricks (IP-address URLs, "@" in URLs, shorteners, script links, public hosting).

Where this sits: external detector. Pure string parsing of the links the
parser found: NOTHING is ever fetched, resolved or followed.
- "http://192.168.4.20/login": a raw IP hides who runs the site.
- "http://paypal.com@evil.example/": everything before "@" is a fake
  user name; the browser really goes to evil.example.
- Shorteners (bit.ly, ...) hide the real destination.
- "javascript:" / "data:" links run code or embed a whole page.
- Pages on public cloud storage (storage.googleapis.com/x/page.html, ...)
  borrow a big company's domain; anyone can publish there.
"""

from urllib.parse import urlsplit

from app.detectors.base import DetectorContext, Finding
from app.detectors.domains import SHORTENERS, is_ip_address, is_public_hosting, org_domain, url_host
from app.parsing import ParsedEmail

CHECK = "url_tricks"
LOCATION = "body:links"


def _has_userinfo(url: str) -> bool:
    """True if the URL has a "user@" part before the host."""
    try:
        return "@" in urlsplit(url.strip()).netloc
    except ValueError:
        return False


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """One row per trick found, or a single pass row.

    Example:
        >>> from app.parsing import ParsedEmail, Link
        >>> email = ParsedEmail(links=[Link("http://10.0.0.5/login", "Log in", "html")])
        >>> detect(email, DetectorContext())[0].result
        'fail'
    """
    ip_hosts: list[str] = []
    userinfo: list[str] = []
    shortened: list[str] = []
    hosted: list[str] = []
    script_links: list[str] = []
    web_links = 0
    for link in email.links:
        href = link.href.strip()
        scheme = href.split(":", 1)[0].lower() if ":" in href else ""
        if scheme in ("javascript", "data", "vbscript"):
            script_links.append(href[:60])
            continue
        if scheme not in ("http", "https"):
            continue  # mailto:, tel:, anchors
        web_links += 1
        host = url_host(href)
        if host and is_ip_address(host):
            ip_hosts.append(host)
        if _has_userinfo(href):
            userinfo.append(href)
        if host in SHORTENERS or org_domain(host) in SHORTENERS:
            shortened.append(host)
        if host and is_public_hosting(host):
            hosted.append(host)

    rows: list[Finding] = []
    if script_links:
        rows.append(Finding("external", CHECK, "fail", "high", 0.9,
                            f"{len(script_links)} link(s) run script code or embed data instead of opening a "
                            "web page.", LOCATION, script_links[0]))
    if userinfo:
        rows.append(Finding("external", CHECK, "fail", "high", 0.9,
                            f"{len(userinfo)} link(s) contain an @ sign that hides the real destination.",
                            LOCATION, userinfo[0]))
    if ip_hosts:
        rows.append(Finding("external", CHECK, "fail", "high", 0.85,
                            f"{len(ip_hosts)} link(s) use a raw IP address instead of a domain name.",
                            LOCATION, ip_hosts[0]))
    if shortened:
        rows.append(Finding("external", CHECK, "warn", "medium", 0.7,
                            f"{len(shortened)} link(s) use a URL shortener that hides the destination.",
                            LOCATION, shortened[0]))
    if hosted:
        rows.append(Finding("external", CHECK, "warn", "medium", 0.7,
                            f"{len(hosted)} link(s) open a page on public cloud storage or free hosting, where "
                            "anyone can publish under a big company's domain.", LOCATION, hosted[0]))
    if not rows:
        rows.append(Finding("external", CHECK, "pass", "low", 0.85,
                            f"Checked {web_links} web link(s): no IP-address, @-sign, shortener, script or "
                            "public-hosting tricks.", LOCATION))
    return rows
