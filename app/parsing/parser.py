"""Parse a raw .eml file into a structured ``ParsedEmail``, safely.

Where this sits in the pipeline: step 1. The API hands the uploaded bytes to
``parse_email``; the detectors (step 2) only ever look at the ParsedEmail.
After this step the raw bytes are dropped: they are never stored.

Safety rules applied here:
- Size and complexity are checked BEFORE Python's email parser runs (see limits.py).
- Every header access is wrapped: malformed headers must not crash the analysis.
- MIME parts are walked with our own loop that has a depth and part-count cap.
- Attachments are never saved or opened. We keep the file name, the declared
  type, the size, and a guess of the real type from the first few bytes.
- No URL is fetched. Links are recorded as text.
"""

import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser
from email.utils import getaddresses
from typing import Literal

from app.parsing.html_scanner import scan_html
from app.parsing.limits import DEFAULT_LIMITS, ParseLimits

# Plain-text URLs. Trailing punctuation is trimmed separately.
_TEXT_URL = re.compile(r"https?://[^\s<>\"'()\[\]{}]+", re.IGNORECASE)
# At least one of these must be present for the file to count as an email.
_EMAIL_HEADERS = ("from", "to", "subject", "date", "received", "message-id", "return-path", "mime-version")

# First bytes of common file types ("magic numbers"), used to spot an
# attachment whose name lies about its type (e.g. "invoice.pdf" that is really a program).
_MAGIC: list[tuple[bytes, str]] = [
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip"),  # also .docx/.xlsx/.pptx, which are zip files
    (b"MZ", "exe"),  # Windows programs
    (b"\x7fELF", "exe"),
    (b"\xd0\xcf\x11\xe0", "ole"),  # old .doc/.xls/.msi
    (b"\x89PNG", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF8", "gif"),
    (b"Rar!", "rar"),
    (b"7z\xbc\xaf", "7z"),
]


class ParseError(Exception):
    """The file cannot be analyzed. ``code`` is safe to show to users and store.

    The message never contains email content, so it is safe to log.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Address:
    """One email address from a header, e.g. ``Address("PayPal", "service@paypal.com", "paypal.com")``."""

    display_name: str
    address: str
    domain: str  # lower-case; "" if the header had no usable address


@dataclass(frozen=True)
class Link:
    """A link found in the body. ``text`` is what the reader sees ("" for bare URLs in plain text)."""

    href: str
    text: str
    source: Literal["html", "text"]
    hidden: bool = False


@dataclass(frozen=True)
class Attachment:
    """Metadata of one attachment. The content itself is not kept."""

    filename: str
    content_type: str  # what the sender DECLARED, e.g. "application/pdf"
    size: int
    sniffed_type: str | None  # what the first bytes say it is: "pdf", "exe", "zip", "html", ... or None


@dataclass(frozen=True)
class HiddenText:
    """Text in the HTML that a human reader would not see, and why."""

    reason: str
    text: str


@dataclass
class ParsedEmail:
    """Everything the detectors look at. Built only by ``parse_email``.

    Attributes:
        sender: The From address (None if missing or unusable).
        reply_to, return_path: Other address headers, if present.
        subject: Decoded Subject header.
        authentication_results: Authentication-Results headers, TOP-MOST FIRST.
            Only the top-most one was added by the receiving server; the rest
            could have been written by the sender.
        received_spf: Received-SPF headers, top-most first.
        text: All text/plain body parts joined.
        html_visible_text: Text a reader would see in the HTML parts.
        hidden_text: Text present in the HTML but hidden from a reader.
        html_comments: HTML comments (invisible, but read by AI tools).
        hiding_elements: Number of HTML elements whose own style hides them.
        has_html: Whether there was any text/html part.
        links: Links from the HTML and bare URLs from the plain text.
        attachments: Attachment metadata.
        limits_hit: Names of soft safety limits that were reached (see limits.py).
        defects: Number of MIME format problems Python's parser noticed.
    """

    sender: Address | None = None
    reply_to: Address | None = None
    return_path: Address | None = None
    subject: str = ""
    authentication_results: list[str] = field(default_factory=list)
    received_spf: list[str] = field(default_factory=list)
    text: str = ""
    html_visible_text: str = ""
    hidden_text: list[HiddenText] = field(default_factory=list)
    html_comments: list[str] = field(default_factory=list)
    hiding_elements: int = 0
    has_html: bool = False
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    limits_hit: list[str] = field(default_factory=list)
    defects: int = 0

    @property
    def visible_text(self) -> str:
        """Subject + everything a human would read in the body."""
        return "\n".join((self.subject, self.text, self.html_visible_text))

    @property
    def all_text(self) -> str:
        """Visible text PLUS hidden text and comments: what an AI reading the source would see."""
        hidden = "\n".join(h.text for h in self.hidden_text)
        return "\n".join((self.visible_text, hidden, "\n".join(self.html_comments)))

    def note_limit(self, name: str) -> None:
        """Record that a soft limit was reached (once per name)."""
        if name not in self.limits_hit:
            self.limits_hit.append(name)


# --------------------------------------------------------------------------- #
# Helpers                                                                     #
# --------------------------------------------------------------------------- #


def _header(msg: Message, name: str) -> str:
    """Decoded header value, or "". Never raises, even on badly broken headers."""
    try:
        value = msg.get(name)
        return str(value) if value is not None else ""
    except Exception:  # the email package can raise on malformed headers: fall back to the raw text
        for key, raw in msg.raw_items():
            if key.lower() == name.lower():
                return str(raw)
        return ""


def _all_headers(msg: Message, name: str) -> list[str]:
    """Every value of a repeated header, in file order (top-most first)."""
    try:
        return [str(value) for value in msg.get_all(name) or []]
    except Exception:  # same fallback as _header
        return [str(raw) for key, raw in msg.raw_items() if key.lower() == name.lower()]


def _address(value: str) -> Address | None:
    """Parse an address header into an Address (the first address only)."""
    if not value.strip():
        return None
    try:
        pairs = getaddresses([value])
    except Exception:  # extremely malformed header
        return None
    for display, addr in pairs:
        if "@" in addr:
            domain = addr.rsplit("@", 1)[1].strip().strip("<>[]").rstrip(".").lower()
            return Address(display.strip(), addr.strip(), domain)
    display = pairs[0][0].strip() if pairs else ""
    return Address(display, "", "") if display else None


def _decode_text(part: Message, limit: int) -> tuple[str, bool]:
    """Decode a text part to str. Returns (text, was_truncated). Tolerates unknown charsets."""
    try:
        content = part.get_content() if isinstance(part, EmailMessage) else None
        text = content if isinstance(content, str) else ""
    except Exception:  # e.g. charset="unknown-8bit": decode leniently rather than drop the part
        payload = part.get_payload(decode=True)
        text = payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else ""
    return (text[:limit], True) if len(text) > limit else (text, False)


def sniff_type(head: bytes) -> str | None:
    """Guess a file's real type from its first bytes.

    Example:
        >>> sniff_type(b"%PDF-1.7 ...")
        'pdf'
    """
    for magic, kind in _MAGIC:
        if head.startswith(magic):
            return kind
    start = head.lstrip()[:64].lower()
    if start.startswith((b"<!doctype html", b"<html", b"<head", b"<script", b"<body")):
        return "html"
    if start.startswith(b"<svg") or (start.startswith(b"<?xml") and b"<svg" in head.lower()):
        return "svg"
    return None


def _attachment(part: Message, filename: str, sniff_bytes: int) -> Attachment:
    """Build attachment metadata. The decoded content is examined, then discarded."""
    try:
        payload = part.get_payload(decode=True)
    except Exception:  # broken transfer encoding
        payload = None
    data = payload if isinstance(payload, bytes) else b""
    return Attachment(
        filename=filename,
        content_type=part.get_content_type(),
        size=len(data),
        sniffed_type=sniff_type(data[:sniff_bytes]),
    )


def _leaf_parts(msg: Message, limits: ParseLimits, parsed: ParsedEmail) -> list[Message]:
    """Walk the MIME tree iteratively, enforcing depth and part-count limits.

    Our own loop instead of ``msg.walk()``: walk() has no depth or count limit.
    """
    leaves: list[Message] = []
    stack: list[tuple[Message, int]] = [(msg, 0)]
    visited = 0
    while stack:
        part, depth = stack.pop()
        visited += 1
        if visited > limits.max_parts:
            parsed.note_limit("too_many_parts")
            break
        parsed.defects += len(getattr(part, "defects", []))
        if part.is_multipart():  # also true for an attached email (message/rfc822)
            if depth >= limits.max_depth:
                parsed.note_limit("mime_depth")
                continue
            children = part.get_payload()
            if isinstance(children, list):
                stack.extend((child, depth + 1) for child in reversed(children))
            continue
        leaves.append(part)
    return leaves


def _text_links(text: str) -> list[Link]:
    """Bare http(s) URLs in plain text."""
    return [Link(url.rstrip(".,;:!?'\""), "", "text") for url in _TEXT_URL.findall(text)]


# --------------------------------------------------------------------------- #
# Public entry point                                                          #
# --------------------------------------------------------------------------- #


def parse_email(raw: bytes, limits: ParseLimits = DEFAULT_LIMITS) -> ParsedEmail:
    """Parse untrusted .eml bytes into a ParsedEmail.

    Args:
        raw: The complete .eml file.
        limits: Safety limits (tests pass smaller ones).

    Returns:
        The ParsedEmail. Soft limits that were reached are listed in ``limits_hit``.

    Raises:
        ParseError: code "empty_file", "file_too_large", "too_complex" or "not_an_email".

    Example:
        >>> email = parse_email(b"From: Ann <ann@example.com>\\r\\nSubject: Hi\\r\\n\\r\\nHello")
        >>> email.sender.domain, email.subject, email.text.strip()
        ('example.com', 'Hi', 'Hello')
    """
    if not raw.strip():
        raise ParseError("empty_file", "The file is empty.")
    if len(raw) > limits.max_bytes:
        raise ParseError("file_too_large", f"The file is larger than {limits.max_bytes // (1024 * 1024)} MB.")
    # Checked on the raw bytes, before parsing: the parser itself recurses into nested parts.
    if raw.lower().count(b"boundary=") > limits.max_multipart_declarations:
        raise ParseError("too_complex", "The email has too many nested parts to analyze safely.")

    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw)
    except RecursionError as exc:
        raise ParseError("too_complex", "The email is nested too deeply to analyze safely.") from exc
    except Exception as exc:  # the parser is lenient; anything else means it isn't an email
        raise ParseError("not_an_email", "The file could not be read as an email.") from exc

    keys = [key.lower() for key in msg.keys()]
    if not any(name in keys for name in _EMAIL_HEADERS):
        raise ParseError("not_an_email", "The file does not look like an email (no email headers found).")

    parsed = ParsedEmail()
    if len(keys) > limits.max_headers:
        parsed.note_limit("too_many_headers")
    parsed.sender = _address(_header(msg, "From"))
    parsed.reply_to = _address(_header(msg, "Reply-To"))
    parsed.return_path = _address(_header(msg, "Return-Path"))
    parsed.subject = _header(msg, "Subject")[: limits.max_text_chars]
    parsed.authentication_results = _all_headers(msg, "Authentication-Results")
    parsed.received_spf = _all_headers(msg, "Received-SPF")

    texts: list[str] = []
    html_texts: list[str] = []
    for part in _leaf_parts(msg, limits, parsed):
        try:
            filename = part.get_filename() or ""
            disposition = part.get_content_disposition()
        except Exception:  # malformed RFC 2231 parameters
            filename, disposition = "(unreadable name)", "attachment"
        content_type = part.get_content_type()
        if filename or disposition == "attachment":
            parsed.attachments.append(_attachment(part, filename or "(unnamed)", limits.sniff_bytes))
            continue
        if content_type == "text/plain":
            text, truncated = _decode_text(part, limits.max_text_chars)
            texts.append(text)
        elif content_type == "text/html":
            parsed.has_html = True
            html, truncated = _decode_text(part, limits.max_text_chars)
            scan = scan_html(html, max_stack=limits.max_html_stack, max_links=limits.max_links)
            html_texts.append(scan.visible_text)
            parsed.hidden_text.extend(HiddenText(reason, text) for reason, text in scan.hidden_text)
            parsed.html_comments.extend(scan.comments)
            parsed.hiding_elements += scan.hiding_elements
            parsed.links.extend(Link(link.href, link.text, "html", link.hidden) for link in scan.links)
            if scan.stack_overflow:
                parsed.note_limit("html_nesting")
        else:
            continue  # inline images and other non-text parts without a name: nothing to read
        if truncated:
            parsed.note_limit("text_truncated")

    parsed.text = "\n".join(texts)
    parsed.html_visible_text = "\n".join(html_texts)
    parsed.links.extend(_text_links(parsed.text))
    if len(parsed.links) > limits.max_links:
        parsed.links = parsed.links[: limits.max_links]
        parsed.note_limit("too_many_links")
    return parsed
