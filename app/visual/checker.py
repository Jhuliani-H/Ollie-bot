"""Conservative comparisons; differences are warnings, never proof of phishing."""
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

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


def coverage(expected: str, actual: str) -> float:
    tokens = Counter(words(expected))
    return sum((tokens & Counter(words(actual))).values()) / max(1, sum(tokens.values()))


@dataclass(frozen=True)
class OCRResult:
    status: str  # ok | unavailable | invalid_image | timeout
    text: str = ""
    confidence: float = 0.0


def compare_view(email: ParsedEmail, snapshot: VisualSnapshot, ocr: OCRResult | None = None) -> list[Finding]:
    rows: list[Finding] = []

    def add(check, result, summary, excerpt=None, confidence=.8):
        rows.append(Finding("internal", check, result, "low", confidence, summary,
                            "body:rendered", excerpt))

    # Do not include Subject or duplicate multipart/plain alternatives in body comparisons.
    parsed = email.html_visible_text if email.has_html else email.text
    visible = " ".join(r.text for r in snapshot.regions if r.visibility == "visible")
    hidden = " ".join(r.text for r in snapshot.regions if r.visibility == "hidden")
    partial = (not snapshot.complete or snapshot.truncated or
               any(r.visibility == "uncertain" for r in snapshot.regions))
    add("visual_capture", "info" if partial else "pass",
        "Only part of the displayed message could be checked." if partial else
        "The selected message body was captured for comparison.")
    if len(words(visible)) < 3 or len(words(parsed)) < 3:
        add("visual_text_match", "unavailable", "There was too little readable text to compare.")
    elif coverage(visible, parsed) < .8:
        add("visual_text_match", "warn", "Some displayed words were not found in the extracted message.", visible)
    elif partial:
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
        if not link.hidden:
            source_links.setdefault(" ".join(words(link.text)), set()).add(destination(link.href))
    changed = [link for link in snapshot.links if " ".join(words(link.text)) in source_links
               and destination(link.href) not in source_links[" ".join(words(link.text))]]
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
