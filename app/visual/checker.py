"""Conservative comparisons; differences are warnings, never proof of phishing."""
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlsplit, urlunsplit

from app.detectors.base import Finding
from app.parsing import ParsedEmail
from app.visual.models import VisualSnapshot


def words(text: str) -> list[str]:
    # Preserve invisible characters: existing Unicode detectors handle them separately.
    return re.findall(r"\w+", unicodedata.normalize("NFC", text).casefold())


def destination(href: str) -> str:
    # Gmail sometimes wraps links in a Google redirect. Only unwrap known wrappers.
    try:
        url = urlsplit(href)
        if url.hostname in {"www.google.com", "google.com", "mail.google.com"} and url.path == "/url":
            query = parse_qs(url.query)
            return (query.get("q") or query.get("url") or [href])[0]
    except ValueError:
        pass
    return href


_DEFAULT_PORTS = {"http": 80, "https": 443}


def comparable(href: str) -> str | None:
    """A link destination in the form a browser stores it, so source and screen can be compared.

    Browsers rewrite addresses harmlessly: they lowercase the scheme and host, add "/"
    to a bare domain, drop default ports and percent-encode spaces. Without matching
    that, legitimate links (for example "http://example.com" in the source shown as
    "http://example.com/") were reported as changed destinations.

    Args:
        href: A link address from the email source or from the displayed page.

    Returns:
        The normalized address, or None for a relative link (like "#top" or
        "page.html"): the browser resolves those against the page's own address
        (Gmail, or about:blank in the local preview), so they can't be compared.

    Example:
        >>> comparable("HTTP://Example.com") == comparable("http://example.com/")
        True
    """
    try:
        url = urlsplit(href.strip())
        port = url.port
    except ValueError:
        return None
    if not url.scheme:
        return None
    scheme = url.scheme.lower()
    netloc = url.netloc.lower()
    if port is not None and _DEFAULT_PORTS.get(scheme) == port:
        netloc = netloc.rsplit(":", 1)[0]
    path = url.path or ("/" if scheme in _DEFAULT_PORTS and netloc else "")
    # Undo percent-encoding on both sides, so "a b" and "a%20b" compare equal.
    return urlunsplit((scheme, netloc, unquote(path), unquote(url.query), unquote(url.fragment)))


def coverage(expected: str, actual: str) -> float:
    tokens = Counter(words(expected))
    return sum((tokens & Counter(words(actual))).values()) / max(1, sum(tokens.values()))


@dataclass(frozen=True)
class OCRResult:
    """Words read from a screenshot by local OCR (see ocr.py).

    ``complete`` is False when only part of the picture could be read (the time
    budget or the word limit ran out). The words that were read are still in
    ``text``; the visual_capture finding then reports the check as partial.
    """
    status: str  # ok | unavailable | invalid_image | timeout
    text: str = ""
    confidence: float = 0.0
    complete: bool = True


def compare_view(email: ParsedEmail, snapshot: VisualSnapshot, ocr: OCRResult | None = None) -> list[Finding]:
    rows: list[Finding] = []

    def add(check, result, summary, excerpt=None, confidence=.8):
        rows.append(Finding("internal", check, result, "low", confidence, summary,
                            "body:rendered", excerpt))

    # Do not include Subject or duplicate multipart/plain alternatives in body comparisons.
    parsed = email.html_visible_text if email.has_html else email.text
    visible = " ".join(r.text for r in snapshot.regions if r.visibility == "visible")
    hidden = " ".join(r.text for r in snapshot.regions if r.visibility == "hidden")
    capture_partial = (not snapshot.complete or snapshot.truncated or
                       any(r.visibility == "uncertain" for r in snapshot.regions))
    # OCR that stopped early left part of the picture unread, so the check is partial too.
    ocr_partial = ocr is not None and ocr.status == "ok" and not ocr.complete
    partial = capture_partial or ocr_partial
    add("visual_capture", "info" if partial else "pass",
        "Only part of the displayed message could be checked." if partial else
        "The selected message body was captured for comparison.")
    if len(words(visible)) < 3 or len(words(parsed)) < 3:
        add("visual_text_match", "unavailable", "There was too little readable text to compare.")
    elif coverage(visible, parsed) < .8:
        add("visual_text_match", "warn", "Some displayed words were not found in the extracted message.", visible)
    elif capture_partial:
        add("visual_text_match", "info", "The captured words agree with the extracted message; uncaptured parts were not checked.")
    elif coverage(parsed, visible) < .8:
        add("visual_text_match", "warn", "Some extracted words were not visible in the displayed message.")
    else:
        add("visual_text_match", "pass", "The extracted and displayed words largely agree.")
    # A short preview line is common and not a strong signal. Ignore page-only hidden controls.
    if len(words(hidden)) >= 5 and coverage(hidden, email.all_text) >= .8:
        add("visual_hidden_text", "warn", "The displayed message contains hidden text also present in its source.", hidden)
    else:
        add("visual_hidden_text", "info", "No substantial source text was confirmed hidden by this capture.")
    source_links: dict[str, set[str]] = {}
    for link in email.links:
        target = comparable(destination(link.href))
        if not link.hidden and target is not None:
            source_links.setdefault(" ".join(words(link.text)), set()).add(target)
    changed = []
    for link in snapshot.links:
        label, target = " ".join(words(link.text)), comparable(destination(link.href))
        if label in source_links and target is not None and target not in source_links[label]:
            changed.append(link)
    if changed:
        add("visual_link_target", "warn", "A displayed link leads somewhere different from the matching link in the source.",
            changed[0].href)
    elif snapshot.links:
        add("visual_link_target", "info", "No changed destination was confirmed for matching links; rewritten or unmatched links need separate checks.")
    else:
        add("visual_link_target", "unavailable", "No displayed links were supplied for comparison.")
    if ocr is None or ocr.status != "ok":
        add("visual_image_text", "unavailable", "Reading words from the captured picture was unavailable.")
    elif ocr.confidence < .65 or len(words(ocr.text)) < 3:
        add("visual_image_text", "unavailable", "The captured picture did not contain enough clearly readable words.")
    elif coverage(ocr.text, visible + " " + parsed) < .8:
        add("visual_image_text", "warn", "The picture contains words absent from the extracted or displayed text; picture text or reading errors may explain this.",
            ocr.text, min(.8, ocr.confidence))
    else:
        add("visual_image_text", "pass", "Words read from the picture largely agree with the message text.", confidence=ocr.confidence)
    return rows
