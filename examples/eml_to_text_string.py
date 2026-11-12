#!/usr/bin/env python3
"""
eml_to_text.py - Turn .eml emails into plain-text files for testing whether
an LLM can act as a realistic spam filter.

What the output keeps (evidence a real spam filter would use):
  - All standard (non-X-) headers, INCLUDING authentication and routing
    headers: Authentication-Results, Received-SPF, DKIM-Signature, ARC-*,
    Received, Return-Path.
  - The body text, with each link shown as:  link text [real URL]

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
# HTML -> TEXT
# ---------------------------------------------------------------------------

class HTMLToText(HTMLParser):
    """Reads HTML piece by piece and collects only the readable text.

    HTMLParser calls handle_starttag for <tag>, handle_endtag for </tag>
    and handle_data for the text between tags. We react to each of them.
    """

    def __init__(self):
        # convert_charrefs=True turns &amp; &nbsp; &#233; ... into real characters
        super().__init__(convert_charrefs=True)
        self.parts = []        # pieces of output text, joined at the end
        self.skip_depth = 0    # > 0 while inside <script>/<style>/...
        self.pre_depth = 0     # > 0 while inside <pre> (keep spacing as-is)
        self.link_href = None  # URL of the <a> link we are currently inside
        self.link_start = 0    # where that link's text starts in self.parts

    def handle_starttag(self, tag, attrs):
        # Entering a block we want to throw away: count it and stop.
        if tag in SKIP_CONTENT_TAGS:
            self.skip_depth += 1
            return
        if self.skip_depth:
            return

        # Add line breaks / bullets so the text keeps its layout.
        if tag == "br":
            self.parts.append("\n")
        elif tag == "li":
            self.parts.append("\n- ")
        elif tag in ("td", "th"):
            self.parts.append("\t")
        elif tag in BLOCK_TAGS:
            self.parts.append("\n")

        if tag == "pre":
            self.pre_depth += 1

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
            link_text = "".join(self.parts[self.link_start:]).strip()
            if href and href.rstrip("/") != link_text.rstrip("/"):
                self.parts.append(f" [{href}]")
            self.link_href = None

        # Block elements also end with a line break (not <li>, which would
        # leave blank lines between list items).
        if tag in BLOCK_TAGS and tag != "li":
            self.parts.append("\n")

    def handle_data(self, data):
        # Text between tags. Ignored while inside <script>/<style>.
        if self.skip_depth:
            return
        # Browsers collapse runs of spaces/newlines into one space; do the
        # same, except inside <pre>.
        if not self.pre_depth:
            data = re.sub(r"\s+", " ", data)
        self.parts.append(data)

    def text(self):
        """Join the pieces and tidy up the whitespace."""
        raw = "".join(self.parts).replace("\xa0", " ")       # non-breaking spaces
        lines = [line.strip() for line in raw.splitlines()]  # trim each line
        text = "\n".join(lines)
        return re.sub(r"\n{3,}", "\n\n", text).strip()       # max 1 blank line


def html_to_text(html):
    """Convert an HTML string to readable plain text."""
    parser = HTMLToText()
    parser.feed(html)
    parser.close()
    return parser.text()


# ---------------------------------------------------------------------------
# EMAIL HELPERS
# ---------------------------------------------------------------------------

def get_body(msg):
    """Return the email body as plain text.

    Emails often contain both a plain-text and an HTML version. We prefer
    HTML because it holds the links, then convert it to text.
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
    return content.strip()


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
    body = remove_banners(body)
    body = mask_recipients(body, addresses, names)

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