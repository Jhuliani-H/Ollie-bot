"""Domain helpers and small reference lists shared by the detectors.

Where this sits in the pipeline: imported by the external detectors (and the
link detector). Pure string functions: nothing here touches the network.

Known simplification: ``org_domain`` uses a short built-in list of two-part
suffixes (co.uk, com.au, ...) instead of the full Public Suffix List. For
production, ship the PSL as a local file (for example with the ``tldextract``
package configured to NEVER download it at runtime).
"""

import ipaddress
from urllib.parse import urlsplit

# Protected brands -> the registrable domains they really send from.
# Used for display-name impersonation, look-alike and homograph checks.
PROTECTED_BRANDS: dict[str, frozenset[str]] = {
    "paypal": frozenset({"paypal.com", "paypal.me"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "icloud": frozenset({"apple.com", "icloud.com"}),
    "microsoft": frozenset({"microsoft.com", "office.com", "office365.com", "outlook.com", "live.com",
                            "hotmail.com", "sharepoint.com", "microsoftonline.com"}),
    "office365": frozenset({"microsoft.com", "office.com", "office365.com"}),
    "outlook": frozenset({"microsoft.com", "outlook.com", "live.com", "hotmail.com"}),
    "google": frozenset({"google.com", "gmail.com", "googlemail.com", "youtube.com"}),
    "gmail": frozenset({"google.com", "gmail.com", "googlemail.com"}),
    "amazon": frozenset({"amazon.com", "amazon.co.uk", "amazon.de", "amazonses.com", "amazonaws.com"}),
    "netflix": frozenset({"netflix.com"}),
    "facebook": frozenset({"facebook.com", "facebookmail.com", "meta.com", "fb.com"}),
    "instagram": frozenset({"instagram.com", "facebookmail.com", "meta.com"}),
    "whatsapp": frozenset({"whatsapp.com", "meta.com"}),
    "metamask": frozenset({"metamask.io", "consensys.io", "consensys.net"}),
    "coinbase": frozenset({"coinbase.com"}),
    "binance": frozenset({"binance.com"}),
    "kraken": frozenset({"kraken.com"}),
    "chase": frozenset({"chase.com", "jpmorgan.com"}),
    "wellsfargo": frozenset({"wellsfargo.com"}),
    "bankofamerica": frozenset({"bankofamerica.com", "bofa.com"}),
    "citibank": frozenset({"citi.com", "citibank.com"}),
    "hsbc": frozenset({"hsbc.com", "hsbc.co.uk"}),
    "dhl": frozenset({"dhl.com", "dhl.de"}),
    "fedex": frozenset({"fedex.com"}),
    "ups": frozenset({"ups.com"}),
    "usps": frozenset({"usps.com"}),
    "docusign": frozenset({"docusign.com", "docusign.net"}),
    "dropbox": frozenset({"dropbox.com"}),
    "linkedin": frozenset({"linkedin.com"}),
    "adobe": frozenset({"adobe.com"}),
}

FREEMAIL: frozenset[str] = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com", "aol.com",
    "icloud.com", "mail.com", "gmx.com", "gmx.de", "proton.me", "protonmail.com", "yandex.com",
    "yandex.ru", "mail.ru", "qq.com", "163.com", "zoho.com",
})

# Domains where ANYONE can get a free subdomain to send from. A message from
# "x.onmicrosoft.com" is technically sent through Microsoft, but the sender is
# just some Microsoft 365 tenant; organizations normally use their own domain.
SHARED_TENANT_DOMAINS: frozenset[str] = frozenset({"onmicrosoft.com"})

SHORTENERS: frozenset[str] = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "v.gd", "lnkd.in",
})

# Free hosting / public cloud storage where anyone can publish a web page under
# a trusted-looking big-company domain. Phishing kits are often hosted there.
# Matched as a suffix of the link's host name.
PUBLIC_HOSTING_SUFFIXES: tuple[str, ...] = (
    "storage.googleapis.com", "firebasestorage.googleapis.com", "firebaseapp.com", "web.app",
    "blob.core.windows.net", "web.core.windows.net", "s3.amazonaws.com", "r2.dev", "pages.dev",
    "workers.dev", "ipfs.io", "dweb.link", "glitch.me", "netlify.app", "vercel.app",
    "000webhostapp.com", "weebly.com", "wixsite.com", "sites.google.com",
)


def is_public_hosting(host: str) -> bool:
    """True if the host is a free/public hosting service (see PUBLIC_HOSTING_SUFFIXES).

    Example:
        >>> is_public_hosting("storage.googleapis.com"), is_public_hosting("bucket.s3.amazonaws.com")
        (True, True)
    """
    host = host.lower()
    return any(host == suffix or host.endswith("." + suffix) for suffix in PUBLIC_HOSTING_SUFFIXES)


# Stand-in for the Public Suffix List (see the module docstring).
_TWO_PART_SUFFIXES: frozenset[str] = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp",
    "co.nz", "com.br", "co.za", "co.in", "com.mx", "com.cn", "com.tr", "com.ar", "co.kr", "com.sg",
})


def org_domain(host: str) -> str:
    """Approximate the registrable ("organizational") domain of a host name.

    Example:
        >>> org_domain("mail.shop.example.co.uk"), org_domain("news.example.com")
        ('example.co.uk', 'example.com')
    """
    labels = [label for label in host.lower().strip(".").split(".") if label]
    if len(labels) >= 3 and ".".join(labels[-2:]) in _TWO_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def url_host(url: str) -> str:
    """Lower-case host name of an http(s) URL, or "" if it has none. Pure parsing, no network.

    Example:
        >>> url_host("https://login.example.com:8443/a?b=c")
        'login.example.com'
    """
    try:
        return (urlsplit(url.strip()).hostname or "").lower().rstrip(".")
    except ValueError:  # e.g. malformed IPv6 brackets
        return ""


def is_ip_address(host: str) -> bool:
    """True for hosts like "192.168.1.10" or "[::1]" (an IP instead of a domain name)."""
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def to_unicode(host: str) -> str:
    """Decode punycode labels ("xn--...") so we can see the real characters.

    Example:
        >>> to_unicode("xn--pypal-4ve.example")
        'p\u0430ypal.example'
    """
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except (UnicodeError, ValueError):
                pass  # invalid punycode: keep it as is
        labels.append(label)
    return ".".join(labels)


def edit_distance(a: str, b: str) -> int:
    """Levenshtein distance: how many single-letter edits turn ``a`` into ``b``.

    Example:
        >>> edit_distance("paypa1", "paypal")
        1
    """
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b)))
        previous = current
    return previous[-1]


def brand_owns(brand: str, domain: str) -> bool:
    """True if ``domain`` (or its organizational domain) really belongs to ``brand``."""
    return org_domain(domain) in PROTECTED_BRANDS.get(brand, frozenset())
