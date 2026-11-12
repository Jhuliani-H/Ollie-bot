#!/usr/bin/env python3
"""
eml_to_text.py - Turn .eml emails into plain-text files for testing whether
an LLM can act as a realistic spam filter.

What the output keeps (evidence a real spam filter would use):
  - All standard (non-X-) headers, INCLUDING authentication and routing
    headers: Authentication-Results, Received-SPF, DKIM-Signature, ARC-*,
    Received, Return-Path.
  - The body text, with each link shown as:  link text [real URL]

What the output shortens (random text added to fool spam filters):
  - Hidden text: text a reader never sees because of its inline style
    (display:none, visibility:hidden, opacity:0, font-size:0, a transparent
    color, max-height:0 with overflow:hidden, moved off-screen) or the
    "hidden" attribute. A hidden block longer than 200 characters keeps its
    first 200 characters, followed by a note like [... 4800 other characters].
    Shorter hidden text is kept as it is.
  - Any unbroken string (no spaces) longer than 200 characters, anywhere in
    the body, is shortened the same way. Links and text in languages written
    without spaces (Chinese, Japanese, Thai ...) are never shortened.

What the output removes (verdicts that would leak the answer, or noise):
  - All X- headers (X-Spam-Status, X-Microsoft-Antispam, X-Mailer, ...)
  - A few email-client and MIME headers (Thread-Index, Content-Type, ...)
  - Subject tags such as [SPAM] or [EXTERNAL]
  - Warning banners such as "CAUTION: This email originated from outside..."
  - HTML tags, <script> and <style> blocks

Privacy:
  - Recipient addresses become [recipient@recipientdomain] everywhere
    (headers and body); recipient display names become [recipient].

Usage:
    python eml_to_text.py folder1 folder2           -> eml_text/folder1/*.txt, eml_text/folder2/*.txt
    python eml_to_text.py message.eml               -> eml_text/message.txt
    python eml_to_text.py *.eml -o converted        -> converted/<name>.txt

Uses only Python's standard library (Python 3.8+), nothing to install.
"""

import argparse                       # reads the command-line options
import glob                           # expands patterns like *.eml
import re                             # pattern matching (tags, banners, addresses)
import sys                            # exit codes and error output
from email import policy              # modern email parsing rules
from email.parser import BytesParser  # reads the .eml file
from email.utils import getaddresses  # splits "Name <a@b.com>, c@d.com" into pairs
from html.parser import HTMLParser    # walks through HTML tag by tag
from pathlib import Path              # file and folder paths


# ---------------------------------------------------------------------------
# SETTINGS - edit these lists to change what gets kept or removed
# ---------------------------------------------------------------------------

# Folder the .txt files go into (created automatically).
DEFAULT_OUTPUT_DIR = "eml_text"

# What recipient addresses and names are replaced with.
RECIPIENT_MASK = "[recipient@recipientdomain]"
RECIPIENT_NAME_MASK = "[recipient]"

# Hidden text and unbroken strings longer than KEEP_CHARS characters keep
# their first KEEP_CHARS characters; the rest is replaced by CUT_NOTE, where
# {count} becomes the number of characters removed.
KEEP_CHARS = 200
CUT_NOTE = "[... {count} other characters]"

# Text with a font size below this many pixels counts as hidden
# (spammers use font-size:0, 1px, 0.1px ...).
MIN_VISIBLE_FONT_PX = 3

# Non-X headers to remove (lowercase). Everything starting with "x-" is
# removed automatically. Authentication headers are NOT listed here, so
# they are kept on purpose.
DROP_HEADERS = {
    # email-client bookkeeping, not useful as evidence
    "thread-index", "thread-topic", "accept-language", "content-language",
    # MIME structure, meaningless once the email is plain text
    "mime-version", "content-type", "content-transfer-encoding",
    "content-disposition", "content-id",
}

# Headers that only ever hold the recipient's address -> fully masked.
RECIPIENT_HEADERS = {
    "to", "cc", "bcc", "delivered-to", "envelope-to", "original-recipient",
    "apparently-to", "resent-to", "resent-cc", "resent-bcc",
}

# Verdict tags your mail system adds to the subject line (case-insensitive).
SUBJECT_TAG_PATTERNS = [
    # [EXTERNAL], [SPAM], [SUSPICIOUS], [Phishing] ... in square brackets
    r"\[\s*(external|ext|external email|external sender|caution|warning|"
    r"spam|possible spam|suspected spam|suspicious|suspicious message|"
    r"phishing|possible phishing|suspected phishing|junk|bulk|unverified|"
    r"not verified|virus|quarantined?|marketing)\s*\]\s*:?",
    # *** SPAM *** style tags
    r"\*{2,}\s*(spam|possible spam|suspected spam|junk|external)\s*\*{2,}",
    # "EXTERNAL:" or "SPAM:" at the very start
    r"^\s*(external|ext|spam|caution|warning)\s*:\s*",
]

# Warning banners mail systems insert into the body. Any paragraph that
# matches one of these is removed.
BANNER_PATTERNS = [
    r"originated from outside (of )?(the|your|this) (organi[sz]ation|company|network)",
    r"(came|comes|is) from (an )?(outside|external) (sender|source|of your organi[sz]ation)",
    r"you don'?t often get email from",
    r"learn why this is important",
    r"do not click (on )?(any )?links or open (any )?attachments unless",
    r"^\s*\[?\s*external( email| sender| message)?\s*\]?\s*:?\s*$",
    r"^\s*(caution|warning|attention)\s*:?\s*(external|this (e-?mail|message))",
    r"this (e-?mail|message) (has been|was) (scanned|flagged|identified)",
    r"(may be|could be|appears to be|is likely) (a )?(phishing|spam|suspicious|spoofed)",
    r"sender (could not be|has not been|was not) (verified|authenticated)",
    r"report (this|as) (phishing|suspicious|spam)",
    r"first time you('ve| have) received (an )?e?-?mail from",
]

# HTML elements whose content is thrown away completely.
SKIP_CONTENT_TAGS = {"script", "style", "noscript", "template", "head"}

# HTML elements that start on a new line in the text output.
BLOCK_TAGS = {
    "p", "div", "section", "article", "header", "footer", "aside", "nav",
    "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "table", "tr",
    "blockquote", "pre", "hr", "dl", "dt", "dd", "form", "fieldset",
    "address", "figure", "figcaption", "main",
}


# ---------------------------------------------------------------------------
# HIDDEN TEXT - working out which text a reader can't see
# ---------------------------------------------------------------------------
#
# While reading the HTML, the parser keeps a stack of the elements that are
# open at that moment (<body> <div> <span> ...). Each entry records whether
# text inside that element is visible, worked out from the element's inline
# style and its parent's entry. Hidden text is written between two marker
# characters, so it can be found and shortened once the body is converted.

# The markers: Unicode "noncharacters", reserved for internal use, so they
# never mean anything in an email (any found in one are deleted).
HIDDEN_START = "\ufdd0"
HIDDEN_END = "\ufdd1"

# Elements that have no content and no end tag.
VOID_TAGS = {
    "area", "base", "basefont", "bgsound", "br", "col", "embed", "frame",
    "hr", "img", "input", "keygen", "link", "meta", "param", "source",
    "track", "wbr",
}

# Browsers close some elements without an end tag ("<li>one<li>two" is two
# list items). For each start tag: (the open tags it closes, the tags where
# the search for them stops, so a <li> in a nested list doesn't close the
# outer list's <li>).
IMPLIED_END = {
    "li": ({"li"}, {"ul", "ol", "table"}),
    "dt": ({"dt", "dd"}, {"dl", "table"}),
    "dd": ({"dt", "dd"}, {"dl", "table"}),
    "tr": ({"tr"}, {"table"}),
    "td": ({"td", "th"}, {"tr", "table"}),
    "th": ({"td", "th"}, {"tr", "table"}),
    "thead": ({"thead", "tbody", "tfoot"}, {"table"}),
    "tbody": ({"thead", "tbody", "tfoot"}, {"table"}),
    "tfoot": ({"thead", "tbody", "tfoot"}, {"table"}),
    "option": ({"option"}, {"select"}),
}
# Every block tag (<div>, <table>, another <p> ...) also closes an open <p>.
P_CLOSED_BY_BLOCK = ({"p"}, {"table", "td", "th", "caption", "button"})

# An end tag such as </div> can't close anything outside the table cell it
# is in, and table end tags (</td>, </tr> ...) stay inside their table.
TABLE_TAGS = {"table", "caption", "thead", "tbody", "tfoot", "tr", "td", "th"}

# Browsers stop nesting elements beyond this depth, and so does this script
# (this also stops huge broken HTML from making it slow).
MAX_DEPTH = 512

# Font sizes in pixels.
DEFAULT_FONT_PX = 16.0
FONT_SIZE_KEYWORDS = {
    "xx-small": 9, "x-small": 10, "small": 13, "medium": 16, "large": 18,
    "x-large": 24, "xx-large": 32, "xxx-large": 48, "initial": 16,
}

# The page itself, before any element is opened: everything is visible.
PAGE = {"tag": None, "gone": False, "font_px": DEFAULT_FONT_PX,
        "invisible": False, "transparent": False, "hidden": False}


def drop_markers(text):
    """Delete the hidden-text markers from text."""
    return text.replace(HIDDEN_START, "").replace(HIDDEN_END, "")


def first_attributes(attrs):
    """Turn HTMLParser's [(name, value), ...] list into a dict. A repeated
    attribute keeps its FIRST value, as in browsers (dict() keeps the last)."""
    result = {}
    for name, value in attrs:
        result.setdefault(name, value)
    return result


def parse_style(style):
    """Read CSS declarations into a dict:
    'Display: none; font-size:0px !important' -> {'display': 'none', 'font-size': '0px'}
    """
    style = re.sub(r"/\*.*?\*/", "", style, flags=re.DOTALL)  # drop /* comments */
    rules = {}
    for declaration in style.split(";"):
        name, colon, value = declaration.partition(":")
        if colon:
            value = re.sub(r"!\s*important", "", value, flags=re.IGNORECASE)
            rules[name.strip().lower()] = value.strip().lower()
    return rules


def css_px(value, em=DEFAULT_FONT_PX, percent_of=None):
    """Convert a CSS length to pixels: '12px' -> 12.0, '2em' -> 2 * em,
    '9pt' -> 12.0, '0' -> 0.0. None for anything else (auto, calc() ...)."""
    match = re.fullmatch(r"([+-]?(?:\d+\.?\d*|\.\d+))(px|pt|em|rem|%)?", value or "")
    if not match:
        return None
    number, unit = float(match.group(1)), match.group(2)
    if number == 0:
        return 0.0
    if unit == "pt":
        return number * 4 / 3
    if unit == "em":
        return number * em
    if unit == "rem":
        return number * DEFAULT_FONT_PX
    if unit == "%":
        return None if percent_of is None else number * percent_of / 100
    return number  # px, or a bare number (old HTML often leaves out "px")


def opacity_value(value):
    """'0.5' -> 0.5, '50%' -> 0.5, anything else -> None."""
    match = re.fullmatch(r"(\d*\.?\d+)(%?)", value or "")
    if not match:
        return None
    number = float(match.group(1))
    return number / 100 if match.group(2) else number


def font_size_px(rules, parent_px):
    """The font size an element's style sets, in pixels, or None if it sets
    none (the element then keeps its parent's size)."""
    if "font-size" in rules:
        words = [rules["font-size"]]
    else:
        # Shorthand such as "font: bold 0px/0 Arial": the size is the first
        # length in it. A bare number such as 700 is the weight, not a size.
        words = [w for w in re.split(r"[\s/]+", rules.get("font", ""))
                 if not (re.fullmatch(r"\d*\.?\d+", w) and float(w) != 0)]
    for word in words:
        if word in FONT_SIZE_KEYWORDS:
            return float(FONT_SIZE_KEYWORDS[word])
        if word == "smaller":
            return parent_px / 1.2
        if word == "larger":
            return parent_px * 1.2
        size = css_px(word, em=parent_px, percent_of=parent_px)
        if size is not None and size >= 0:
            return size
    return None


def is_transparent(color):
    """True for colors nobody can see: transparent, rgba(0,0,0,0), #fff0 ..."""
    if color == "transparent":
        return True
    match = re.fullmatch(r"(?:rgba?|hsla?)\((.*)\)", color)
    if match:  # a 4th value is the alpha (0 = fully see-through)
        values = re.split(r"[\s,/]+", match.group(1).strip())
        alpha = opacity_value(values[3]) if len(values) == 4 else None
        return alpha is not None and alpha < 0.1
    if re.fullmatch(r"#[0-9a-f]{4}", color):  # #RGBA
        return color[4] == "0"
    if re.fullmatch(r"#[0-9a-f]{8}", color):  # #RRGGBBAA
        return int(color[7:], 16) < 26
    return False


def removes_element(rules, attrs):
    """True if the element and everything inside it are invisible, in a way
    no element inside it can undo."""
    display = rules.get("display")
    if display == "none" or (display is None and "hidden" in attrs):
        return True
    opacity = opacity_value(rules.get("opacity"))
    if opacity is not None and opacity < 0.1:
        return True
    # Squeezed to nothing, with the overflow cut off: max-height:0; overflow:hidden
    if any(rules.get(name) in ("hidden", "clip")
           for name in ("overflow", "overflow-x", "overflow-y")):
        for name in ("height", "max-height", "width", "max-width"):
            size = css_px(rules.get(name))
            if size is not None and size <= 1:
                return True
    # Moved far off the screen: position:absolute; left:-9999px
    for name in ("left", "top", "margin-left", "margin-top", "text-indent"):
        offset = css_px(rules.get(name))
        if offset is not None and offset <= -500:
            return True
    return False


def element_state(tag, attrs, parent):
    """Work out whether text inside a newly opened element is visible."""
    attrs = first_attributes(attrs)
    rules = parse_style(attrs.get("style") or "")

    # Hidden for good: nothing inside the element can show again.
    gone = parent["gone"] or removes_element(rules, attrs)

    # Passed down to the elements inside, which can undo it with a value of
    # their own. Normal emails often put font-size:0 on a layout wrapper and
    # a real size on the text inside it; that text is visible.
    font_px = font_size_px(rules, parent["font_px"])
    if font_px is None:
        font_px = parent["font_px"]

    invisible = parent["invisible"]
    if rules.get("visibility") in ("hidden", "collapse"):
        invisible = True
    elif rules.get("visibility") == "visible":
        invisible = False

    transparent = parent["transparent"]
    color = rules.get("color")
    if color and color not in ("inherit", "unset", "currentcolor"):
        transparent = is_transparent(color)

    hidden = gone or invisible or transparent or font_px < MIN_VISIBLE_FONT_PX
    return {"tag": tag, "gone": gone, "font_px": font_px,
            "invisible": invisible, "transparent": transparent, "hidden": hidden}


# ---------------------------------------------------------------------------
# HTML -> TEXT
# ---------------------------------------------------------------------------

class HTMLToText(HTMLParser):
    """Reads HTML piece by piece and collects only the readable text.

    HTMLParser calls handle_starttag for <tag>, handle_endtag for </tag>
    and handle_data for the text between tags. We react to each of them.
    Text inside hidden elements is wrapped in HIDDEN_START ... HIDDEN_END.
    """

    def __init__(self):
        # convert_charrefs=True turns &amp; &nbsp; &#233; ... into real characters
        super().__init__(convert_charrefs=True)
        self.parts = []        # pieces of output text, joined at the end
        self.skip_depth = 0    # > 0 while inside <script>/<style>/...
        self.pre_depth = 0     # > 0 while inside <pre> (keep spacing as-is)
        self.link_href = None  # URL of the <a> link we are currently inside
        self.link_start = 0    # where that link's text starts in self.parts
        self.stack = [PAGE]    # open elements and their visibility, innermost last
        self.in_hidden = False  # True while writing hidden text

    def write(self, text, hidden=None):
        """Add text to the output, marking where hidden text starts and ends.
        By default the text is hidden if text in the current element is."""
        text = drop_markers(text)  # markers inside the email itself are deleted
        if not text:
            return
        if hidden is None:
            hidden = self.stack[-1]["hidden"]
        if hidden != self.in_hidden:
            self.parts.append(HIDDEN_START if hidden else HIDDEN_END)
            self.in_hidden = hidden
        self.parts.append(text)

    def close_nearest(self, tags, stop_at):
        """Close the innermost open element whose tag is in `tags`, plus any
        element left unclosed inside it. Gives up at a tag in `stop_at`."""
        for i in range(len(self.stack) - 1, 0, -1):  # stack[0] is the page
            tag = self.stack[i]["tag"]
            if tag in tags:
                del self.stack[i:]
                return
            if tag in stop_at:
                return

    def handle_starttag(self, tag, attrs):
        # Entering a block we want to throw away: count it and stop.
        if tag in SKIP_CONTENT_TAGS:
            self.skip_depth += 1
            return
        if self.skip_depth:
            return

        # Close what this tag ends without an end tag (<li>one<li>two).
        if tag in IMPLIED_END:
            self.close_nearest(*IMPLIED_END[tag])
        if tag in BLOCK_TAGS:
            self.close_nearest(*P_CLOSED_BY_BLOCK)

        # Add line breaks / bullets so the text keeps its layout.
        if tag == "br":
            self.write("\n")
        elif tag == "li":
            self.write("\n- ")
        elif tag in ("td", "th"):
            self.write("\t")
        elif tag in BLOCK_TAGS:
            self.write("\n")

        if tag == "pre":
            self.pre_depth += 1

        # Open the element, noting whether the text inside it is visible.
        if tag not in VOID_TAGS and len(self.stack) < MAX_DEPTH:
            self.stack.append(element_state(tag, attrs, self.stack[-1]))

        # Remember a link's real destination so we can show it after its text.
        if tag == "a":
            self.link_href = dict(attrs).get("href")
            self.link_start = len(self.parts)

    def handle_startendtag(self, tag, attrs):
        # Self-closing tags such as <br/> behave like a normal start tag.
        if tag not in SKIP_CONTENT_TAGS:
            self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        # Leaving a thrown-away block.
        if tag in SKIP_CONTENT_TAGS:
            if self.skip_depth:
                self.skip_depth -= 1
            return
        if self.skip_depth:
            return

        if tag == "pre" and self.pre_depth:
            self.pre_depth -= 1

        # End of a link: write " [URL]" after its text, unless the visible
        # text already IS that URL (no point repeating it).
        if tag == "a" and self.link_href:
            href = self.link_href.strip()
            link_text = drop_markers("".join(self.parts[self.link_start:])).strip()
            if href and href.rstrip("/") != link_text.rstrip("/"):
                # Tiny or see-through text doesn't hide the link itself, which
                # often wraps a visible image (icons in a font-size:0 cell).
                link = self.stack[-1]
                self.write(f" [{href}]", hidden=link["gone"] or link["invisible"])
            self.link_href = None

        # Close the element, and anything left unclosed inside it.
        if tag in TABLE_TAGS:
            self.close_nearest({tag}, {"table"})
        else:
            self.close_nearest({tag}, {"table", "td", "th", "caption"})

        # Block elements also end with a line break (not <li>, which would
        # leave blank lines between list items).
        if tag in BLOCK_TAGS and tag != "li":
            self.write("\n")

    def handle_data(self, data):
        # Text between tags. Ignored while inside <script>/<style>.
        if self.skip_depth:
            return
        # Browsers collapse runs of spaces/newlines into one space; do the
        # same, except inside <pre>.
        if not self.pre_depth:
            data = re.sub(r"\s+", " ", data)
        self.write(data)

    def text(self):
        """Join the pieces and tidy up the whitespace."""
        raw = "".join(self.parts)
        if self.in_hidden:
            raw += HIDDEN_END  # the email ended inside hidden text
        return tidy(raw)


def tidy(text):
    """Trim every line and allow at most one blank line in a row."""
    text = text.replace("\xa0", " ")                      # non-breaking spaces
    lines = [line.strip() for line in text.splitlines()]  # trim each line
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def html_to_text(html):
    """Convert an HTML string to readable plain text. Hidden text comes out
    wrapped in HIDDEN_START ... HIDDEN_END (see shorten_hidden_text)."""
    parser = HTMLToText()
    parser.feed(html)
    parser.close()
    return parser.text()


# ---------------------------------------------------------------------------
# SHORTENING RANDOM TEXT
# ---------------------------------------------------------------------------

# One block of hidden text, HIDDEN_START ... HIDDEN_END, joined with any
# hidden text that follows on the same line after nothing but spaces (so
# 30 hidden <span>s in a row count as one block, but two hidden <div>s,
# which sit on separate lines, are two blocks).
_HIDDEN_PIECE = f"{HIDDEN_START}[^{HIDDEN_START}{HIDDEN_END}]*{HIDDEN_END}"
HIDDEN_BLOCK = re.compile(rf"{_HIDDEN_PIECE}(?:[^\S\r\n]*{_HIDDEN_PIECE})*")

# Something that looks like a link: long, but not random text.
LINK = re.compile(r"(https?|ftp)://|www\.|mailto:", re.IGNORECASE)

# Scripts written without spaces between words (Thai, Lao, Burmese, Khmer,
# Japanese, Chinese): a long unbroken string of these is normal text.
NO_SPACE_SCRIPT = re.compile(
    "[\u0e00-\u0eff\u1000-\u109f\u1780-\u17ff\u3000-\u30ff"
    "\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uff00-\uffef]")


def cut(text):
    """Keep the first KEEP_CHARS characters and replace the rest by CUT_NOTE."""
    note = CUT_NOTE.format(count=len(text) - KEEP_CHARS)
    return text[:KEEP_CHARS].rstrip() + " " + note


def shorten_hidden_text(text):
    """Cut every block of hidden text longer than KEEP_CHARS characters, and
    remove the hidden-text markers."""
    if HIDDEN_START not in text:
        return text  # nothing hidden (or a plain-text email)

    def shorten(match):
        hidden = drop_markers(match.group(0))
        flat = re.sub(r"\s+", " ", hidden).strip()  # one line, single spaces
        if len(flat) <= KEEP_CHARS:
            return hidden  # short hidden text stays exactly as it was
        # Keep the line breaks around the block, and add a space where it
        # would otherwise stick to a visible word.
        lead = hidden[:len(hidden) - len(hidden.lstrip())]
        trail = hidden[len(hidden.rstrip()):]
        if not lead and match.start() > 0 and not text[match.start() - 1].isspace():
            lead = " "
        if not trail and match.end() < len(text) and not text[match.end()].isspace():
            trail = " "
        return lead + cut(flat) + trail

    return tidy(HIDDEN_BLOCK.sub(shorten, text))


def shorten_long_strings(text):
    """Cut every unbroken string (no spaces) longer than KEEP_CHARS characters,
    unless it is a link or text in a language written without spaces. This
    catches random strings hidden in ways the parser can't see (white text on
    a white background, CSS classes) and random strings in plain-text emails."""
    def shorten(match):
        word = match.group(0)
        if LINK.search(word) or NO_SPACE_SCRIPT.search(word):
            return word
        return cut(word)

    return re.sub(rf"\S{{{KEEP_CHARS + 1},}}", shorten, text)


# ---------------------------------------------------------------------------
# EMAIL HELPERS
# ---------------------------------------------------------------------------

def get_body(msg):
    """Return the email body as plain text.

    Emails often contain both a plain-text and an HTML version. We prefer
    HTML because it holds the links, then convert it to text. Hidden HTML
    text comes back wrapped in HIDDEN_START ... HIDDEN_END markers.
    """
    part = msg.get_body(preferencelist=("html", "plain"))
    if part is None:
        return ""
    try:
        content = part.get_content()  # decodes base64 / quoted-printable + charset
    except (LookupError, UnicodeDecodeError):
        # Unknown or broken charset: decode as UTF-8 and replace bad bytes.
        content = (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")

    if part.get_content_type() == "text/html":
        return html_to_text(content)
    return drop_markers(content).strip()


def get_recipients(msg):
    """Collect the recipients' addresses and display names, to mask them."""
    values = [str(v) for name, v in msg.items() if name.lower() in RECIPIENT_HEADERS]
    addresses, names = set(), set()
    for name, address in getaddresses(values):  # -> [("Bob Smith", "bob@corp.com"), ...]
        if address:
            addresses.add(address.strip().lower())
        name = name.strip().strip('"').strip()
        # Skip very short names so we don't replace common words by accident.
        if len(name) >= 3 and "@" not in name:
            names.add(name)
    return addresses, names


def mask_recipients(text, addresses, names):
    """Replace every recipient address and display name found in text."""
    # Longest first, so "bob.smith@corp.com" is replaced before "bob@corp.com".
    for address in sorted(addresses, key=len, reverse=True):
        text = re.sub(re.escape(address), RECIPIENT_MASK, text, flags=re.IGNORECASE)
    for name in sorted(names, key=len, reverse=True):
        # \b = word boundary, so "Bob Smith" doesn't match inside "Bob Smithson"
        text = re.sub(r"\b" + re.escape(name) + r"\b", RECIPIENT_NAME_MASK,
                      text, flags=re.IGNORECASE)
    return text


def clean_subject(subject):
    """Remove verdict tags like [SPAM] or [EXTERNAL] from the subject."""
    previous = None
    while previous != subject:  # repeat until nothing changes (stacked tags)
        previous = subject
        for pattern in SUBJECT_TAG_PATTERNS:
            subject = re.sub(pattern, "", subject, flags=re.IGNORECASE).strip()
    return subject


def remove_banners(body):
    """Drop every paragraph that looks like a mail-system warning banner."""
    paragraphs = re.split(r"\n\s*\n", body)  # paragraphs are separated by blank lines
    kept = []
    for paragraph in paragraphs:
        is_banner = any(re.search(p, paragraph, flags=re.IGNORECASE | re.MULTILINE)
                        for p in BANNER_PATTERNS)
        if not is_banner:
            kept.append(paragraph)
    return "\n\n".join(kept).strip()


def keep_header(name):
    """True if a header should appear in the output."""
    name = name.lower()
    return not name.startswith("x-") and name not in DROP_HEADERS


# ---------------------------------------------------------------------------
# MAIN CONVERSION
# ---------------------------------------------------------------------------

def eml_to_text(eml_path):
    """Read one .eml file and return the cleaned text."""
    # Parse the raw file into an email message object.
    with open(eml_path, "rb") as f:
        msg = BytesParser(policy=policy.default).parse(f)

    addresses, names = get_recipients(msg)
    lines = []

    # --- Headers, in their original order ---
    for name, value in msg.items():
        if not keep_header(name):
            continue
        # Collapse folded (multi-line) header values onto one line.
        value = re.sub(r"\s+", " ", str(value)).strip()

        if name.lower() in RECIPIENT_HEADERS:
            # One mask per address, so the count of recipients stays visible.
            count = len([a for _, a in getaddresses([value]) if a])
            value = ", ".join([RECIPIENT_MASK] * max(count, 1))
        else:
            if name.lower() == "subject":
                value = clean_subject(value)
            # Recipient can also hide in e.g. "Received: ... for <bob@corp.com>".
            value = mask_recipients(value, addresses, names)

        lines.append(f"{name}: {value}")

    # --- Attachment names (useful evidence: "invoice.pdf.exe") ---
    attachments = [p.get_filename() for p in msg.iter_attachments() if p.get_filename()]
    if attachments:
        lines.append("Attachments: " + ", ".join(attachments))

    # --- Body ---
    body = get_body(msg)
    body = mask_recipients(body, addresses, names)  # before cutting, so no half address is left
    body = shorten_hidden_text(body)                # hidden text -> first KEEP_CHARS + CUT_NOTE
    body = shorten_long_strings(body)               # the same for long unbroken strings
    body = remove_banners(body)
    body = mask_recipients(body, addresses, names)  # again, for an address a hidden tag split

    lines += ["", "-" * 72, "", body]  # separator line between headers and body
    return "\n".join(lines) + "\n"


# Header names that show a file is an email, whatever its extension.
EMAIL_HEADER_HINT = re.compile(
    rb"^(from|to|subject|date|received|return-path|message-id|"
    rb"mime-version|delivered-to|content-type):",
    re.IGNORECASE | re.MULTILINE,
)


def looks_like_email(path):
    """True if the file is an email: either it ends in .eml, or its first
    few KB contain at least two typical email header lines (From:, Subject:,
    Received:, ...). This lets us convert emails saved without an extension
    while skipping other files in the folder (readme, index, .DS_Store...).
    """
    if path.suffix.lower() == ".eml":
        return True
    try:
        with open(path, "rb") as f:
            start = f.read(8192)  # the headers are at the top of the file
    except OSError:
        return False
    return len(EMAIL_HEADER_HINT.findall(start)) >= 2


def output_name(source):
    """Name of the .txt file for a given email file.

    "message.eml" -> "message.txt"
    "00001.7c53336b37" (no real extension) -> "00001.7c53336b37.txt"
    For files without .eml we keep the whole name, because many email
    datasets use names like 00001.<hash> and cutting at the dot would make
    different emails end up with the same name.
    """
    if source.suffix.lower() == ".eml":
        return source.stem + ".txt"
    return source.name + ".txt"


def find_eml_files(inputs, out_dir):
    """Turn the command-line inputs into (source file, target file) pairs.

    Each input can be:
      - a folder          -> every email file in it (.eml or no extension),
                             written to out_dir/<folder name>/
      - a pattern (*.eml) -> every matching file, written to out_dir/
      - a single file     -> written to out_dir/
    We expand folders and patterns ourselves because Windows PowerShell and
    Command Prompt don't do it for us.
    """
    pairs = []
    for item in inputs:
        path = Path(item)
        if path.is_dir():
            # A folder: give it its own output subfolder so files with the
            # same name in different input folders don't overwrite each other.
            target_dir = out_dir / path.resolve().name
            files = sorted(p for p in path.iterdir() if p.is_file())
            sources = [p for p in files if looks_like_email(p)]
            skipped = len(files) - len(sources)
            if skipped:
                print(f"Skipped {skipped} non-email file(s) in: {path}", file=sys.stderr)
            if not sources:
                print(f"No email files found in: {path}", file=sys.stderr)
        elif any(ch in item for ch in "*?["):
            # A wildcard pattern such as data/*.eml
            target_dir = out_dir
            sources = sorted(Path(p) for p in glob.glob(item) if Path(p).is_file())
            if not sources:
                print(f"No files match: {item}", file=sys.stderr)
        else:
            # A single file
            target_dir = out_dir
            sources = [path]

        for source in sources:
            pairs.append((source, target_dir / output_name(source)))
    return pairs


def main():
    # Read the command line: folders/files/patterns and an optional output folder.
    parser = argparse.ArgumentParser(description="Convert .eml files to text for spam-filter testing.")
    parser.add_argument("inputs", nargs="+",
                        help="folder(s), email file(s) or patterns like data/*.eml")
    parser.add_argument("-o", "--output-dir", default=DEFAULT_OUTPUT_DIR,
                        help=f"folder for the .txt files (default: {DEFAULT_OUTPUT_DIR})")
    args = parser.parse_args()

    out_dir = Path(args.output_dir)

    failures = 0
    for source, target in find_eml_files(args.inputs, out_dir):
        try:
            # Create the output folder (and subfolder) if it doesn't exist yet.
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(eml_to_text(source), encoding="utf-8")
            print(f"{source} -> {target}")
        except Exception as error:
            # Report the problem but keep converting the other files.
            failures += 1
            print(f"Failed: {source}: {error}", file=sys.stderr)

    return 1 if failures else 0  # non-zero exit code if anything failed


if __name__ == "__main__":
    sys.exit(main())