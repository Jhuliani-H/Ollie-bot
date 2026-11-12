"""Scan an HTML email body: visible text, hidden text, links and comments.

Where this sits in the pipeline: called by ``parser.py`` for every text/html
part. The detectors never see raw HTML tags, only what this scanner extracts.

Why track hidden text: a human reading the email sees only the rendered
page, but spam filters and AI assistants read the source. Attackers hide text
there (random words to confuse filters, or instructions aimed at AI readers).
We follow inline styles down the element tree to know which text a human
would actually see.

SECURITY: this is pure string processing with Python's built-in HTMLParser.
Nothing is fetched (no images, no stylesheets, no links), and no script runs.
"""

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

# Elements that never have a closing tag, so they never wrap text.
_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
# Their text is never shown to the reader (and is not "hidden text" either).
_SKIP_CONTENT = {"script", "style", "title", "template"}
# Block elements: add a line break so words from neighboring cells don't merge.
_BLOCK = {"p", "div", "br", "tr", "td", "th", "li", "ul", "ol", "table", "h1", "h2", "h3", "h4", "h5", "h6",
          "section", "article", "header", "footer", "blockquote", "center"}

_NAMED_COLORS = {"white": "#ffffff", "black": "#000000", "red": "#ff0000", "transparent": "transparent"}
_NUMBER = re.compile(r"^\s*(-?[\d.]+)\s*([a-z%]*)")


@dataclass(frozen=True)
class ScannedLink:
    """One <a href> element: where it goes, what it shows, and whether a human could see it."""

    href: str
    text: str
    hidden: bool


@dataclass
class HtmlScan:
    """Everything the detectors need from one HTML part."""

    visible_text: str = ""
    hidden_text: list[tuple[str, str]] = field(default_factory=list)  # (reason, text)
    comments: list[str] = field(default_factory=list)
    links: list[ScannedLink] = field(default_factory=list)
    hiding_elements: int = 0  # elements whose own style hides them
    stack_overflow: bool = False  # nesting deeper than the limit


@dataclass
class _Frame:
    """What we know about one open element: inherited visibility and colors."""

    tag: str
    hidden_reason: str | None
    color: str
    background: str
    skip: bool


def _parse_style(style: str) -> dict[str, str]:
    """Turn ``"color: red; font-size:0 !important"`` into ``{"color": "red", "font-size": "0"}``."""
    result: dict[str, str] = {}
    for declaration in style.split(";"):
        name, sep, value = declaration.partition(":")
        if sep:
            result[name.strip().lower()] = value.replace("!important", "").strip().lower()
    return result


def _normalize_color(value: str | None) -> str | None:
    """Normalize a CSS color so that "#FFF", "#ffffff", "white" and "rgb(255,255,255)" compare equal."""
    value = (value or "").strip().lower()
    if not value:
        return None
    rgb = re.match(r"rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*(?:,\s*([\d.]+)\s*)?\)", value)
    if rgb:
        if rgb.group(4) is not None and float(rgb.group(4)) == 0:
            return "transparent"
        return "#" + "".join(f"{min(int(rgb.group(i)), 255):02x}" for i in (1, 2, 3))
    token = value.split()[0]  # "background: #fff url(x.png)" -> "#fff"
    if token in _NAMED_COLORS:
        return _NAMED_COLORS[token]
    if re.fullmatch(r"#[0-9a-f]{3}", token):
        return "#" + "".join(ch * 2 for ch in token[1:])
    if re.fullmatch(r"#[0-9a-f]{6}", token):
        return token
    return None  # unknown formats are ignored rather than guessed


def _number(value: str) -> tuple[float, str] | None:
    """Split a CSS length like "0.5px" into (0.5, "px"), or None."""
    match = _NUMBER.match(value)
    if not match:
        return None
    try:
        return float(match.group(1)), match.group(2)
    except ValueError:
        return None


def _hiding_reason(attrs: dict[str, str], style: dict[str, str]) -> str | None:
    """Return why this element's own attributes hide it from a human, or None."""
    if "hidden" in attrs:
        return "hidden attribute"
    if style.get("display") == "none":
        return "display:none"
    if style.get("visibility") in ("hidden", "collapse"):
        return "visibility:hidden"
    font_size = _number(style.get("font-size", ""))
    if font_size and (font_size[0] == 0 or (font_size[1] in ("px", "pt") and font_size[0] <= 1)):
        return "zero or tiny font size"
    opacity = _number(style.get("opacity", ""))
    if opacity and opacity[0] == 0:
        return "opacity:0"
    if style.get("overflow") == "hidden":
        for prop in ("max-height", "height", "max-width", "width"):
            size = _number(style.get(prop, ""))
            if size and size[0] == 0:
                return "zero size with overflow hidden"
    for prop in ("left", "top", "text-indent", "margin-left"):
        offset = _number(style.get(prop, ""))
        if offset and offset[0] <= -1000:
            return "moved off-screen"
    return None


class _Scanner(HTMLParser):
    """Walks the HTML once, keeping a stack of open elements and their inherited styles."""

    def __init__(self, max_stack: int, max_links: int) -> None:
        super().__init__(convert_charrefs=True)  # &zwnj; &#8203; etc. become real characters
        self.result = HtmlScan()
        self._visible: list[str] = []
        # Default page: black text on white, so white text with no background set is invisible.
        self._stack: list[_Frame] = [_Frame("#root", None, "#000000", "#ffffff", False)]
        self._max_stack = max_stack
        self._max_links = max_links
        self._link_href: str | None = None
        self._link_text: list[str] = []
        self._link_hidden = False

    # --- elements ---------------------------------------------------------
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _BLOCK:
            self._visible.append("\n")
        attr_map = {name.lower(): (value or "") for name, value in attrs}
        if tag == "a":
            self._close_link()
            self._link_href = attr_map.get("href", "").strip()
            self._link_text, self._link_hidden = [], False
        if tag in _VOID:
            return
        if len(self._stack) >= self._max_stack:
            self.result.stack_overflow = True  # stop tracking deeper elements; text still counts
            return
        parent = self._stack[-1]
        style = _parse_style(attr_map.get("style", ""))
        own_reason = _hiding_reason(attr_map, style)
        if own_reason:
            self.result.hiding_elements += 1
        color = _normalize_color(style.get("color")) or (
            _normalize_color(attr_map.get("color")) if tag == "font" else None)
        background = (_normalize_color(style.get("background-color"))
                      or _normalize_color(style.get("background"))
                      or _normalize_color(attr_map.get("bgcolor")))
        if background == "transparent":
            background = None  # transparent shows the parent's background
        self._stack.append(_Frame(
            tag=tag,
            hidden_reason=parent.hidden_reason or own_reason,
            color=color or parent.color,
            background=background or parent.background,
            skip=parent.skip or tag in _SKIP_CONTENT,
        ))

    def handle_endtag(self, tag: str) -> None:
        if tag in _BLOCK:
            self._visible.append("\n")
        if tag == "a":
            self._close_link()
        # Pop back to the matching open element. Unmatched end tags (common in
        # sloppy email HTML) are ignored instead of corrupting the stack.
        for index in range(len(self._stack) - 1, 0, -1):
            if self._stack[index].tag == tag:
                del self._stack[index:]
                break

    # --- content ----------------------------------------------------------
    def handle_data(self, data: str) -> None:
        frame = self._stack[-1]
        if frame.skip:
            return
        reason = frame.hidden_reason
        if reason is None and data.strip() and frame.color == frame.background:
            reason = "text color same as background"
        if reason and data.strip():
            hidden = self.result.hidden_text
            if hidden and hidden[-1][0] == reason:  # merge neighbors with the same reason
                hidden[-1] = (reason, hidden[-1][1] + data)
            else:
                hidden.append((reason, data))
        else:
            self._visible.append(data)
        if self._link_href is not None:
            self._link_text.append(data)
            self._link_hidden = self._link_hidden or bool(reason)

    def handle_comment(self, data: str) -> None:
        text = data.strip()
        # Outlook "conditional comments" ([if mso]...) are layout code, not text.
        if text and not text.startswith("[if") and not text.startswith("<![endif]") and re.search(r"[A-Za-z]{3}", text):
            self.result.comments.append(text)

    def close(self) -> None:
        super().close()
        self._close_link()
        self.result.visible_text = re.sub(r"[ \t\r\f\v]+", " ", "".join(self._visible))

    def _close_link(self) -> None:
        if self._link_href is None:
            return
        if len(self.result.links) < self._max_links:
            text = re.sub(r"\s+", " ", "".join(self._link_text)).strip()
            self.result.links.append(ScannedLink(self._link_href, text, self._link_hidden))
        self._link_href = None


def scan_html(html: str, max_stack: int = 512, max_links: int = 2000) -> HtmlScan:
    """Scan one HTML document.

    Args:
        html: The decoded HTML source (untrusted).
        max_stack: How many nested open elements to track.
        max_links: Stop collecting links after this many.

    Returns:
        An HtmlScan with visible text, hidden text (with the reason it is hidden),
        comments, and links.

    Example:
        >>> scan = scan_html('<p>Hi</p><div style="display:none">secret</div>')
        >>> scan.visible_text.strip(), scan.hidden_text
        ('Hi', [('display:none', 'secret')])
    """
    scanner = _Scanner(max_stack=max_stack, max_links=max_links)
    try:
        scanner.feed(html)
        scanner.close()
    except Exception:  # HTMLParser is very lenient; this is a last-resort guard against odd input
        scanner.result.visible_text = re.sub(r"[ \t\r\f\v]+", " ", "".join(scanner._visible))
    return scanner.result
