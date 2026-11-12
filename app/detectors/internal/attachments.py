"""Detector: attachment tricks (double extensions, risky types, type mismatches).

Where this sits: internal detector. Uses only attachment METADATA from the
parser (name, declared type, first-bytes type). Attachments are never opened,
saved, or run.

Tricks covered:
- double extension: "invoice.pdf.exe" (Windows hides the last extension by default)
- risky types: programs, scripts, HTML pages (fake login forms), disk images, shortcuts
- type mismatch: a file named ".pdf" whose first bytes say it is a program or a web page
"""

from app.detectors.base import DetectorContext, Finding
from app.parsing import ParsedEmail

CHECK = "attachment_tricks"

RISKY_EXTENSIONS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "msi", "jar", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta",
    "html", "htm", "shtml", "xhtml", "svg", "iso", "img", "vhd", "lnk", "one", "docm", "xlsm", "pptm", "reg",
}
DOCUMENT_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg",
                       "png", "gif", "zip", "mp3", "mp4"}
# The real type each extension should have (as reported by the parser's sniff_type()).
EXPECTED_TYPE = {"pdf": "pdf", "docx": "zip", "xlsx": "zip", "pptx": "zip", "zip": "zip", "doc": "ole",
                 "xls": "ole", "ppt": "ole", "png": "png", "jpg": "jpeg", "jpeg": "jpeg", "gif": "gif",
                 "rar": "rar", "7z": "7z"}
DANGEROUS_CONTENT = {"exe", "html", "svg"}  # opens as a program or a web page


def _extensions(filename: str) -> list[str]:
    """The last two extensions, lower-case: "Invoice.PDF.exe" -> ["pdf", "exe"]."""
    parts = filename.lower().strip().rstrip(".").split(".")
    return [part.strip() for part in parts[1:]][-2:]


def detect(email: ParsedEmail, ctx: DetectorContext) -> list[Finding]:
    """Report the most serious attachment problem, or a pass row.

    Example:
        >>> from app.parsing import ParsedEmail, Attachment
        >>> email = ParsedEmail(attachments=[Attachment("invoice.pdf.exe", "application/pdf", 10, "exe")])
        >>> detect(email, DetectorContext())[0].severity
        'critical'
    """
    if not email.attachments:
        return [Finding("internal", CHECK, "pass", "low", 0.95, "The email has no attachments.", "attachments")]

    findings: list[Finding] = []
    for attachment in email.attachments:
        exts = _extensions(attachment.filename)
        last = exts[-1] if exts else ""
        sniffed = attachment.sniffed_type
        if len(exts) == 2 and exts[0] in DOCUMENT_EXTENSIONS and last in RISKY_EXTENSIONS:
            findings.append(Finding("internal", CHECK, "fail", "critical", 0.9,
                                    "An attachment uses a double extension that disguises a risky file type "
                                    "as a document.", "attachments", attachment.filename))
        elif last in EXPECTED_TYPE and sniffed and sniffed != EXPECTED_TYPE[last] and sniffed in DANGEROUS_CONTENT:
            findings.append(Finding("internal", CHECK, "fail", "critical", 0.9,
                                    "An attachment's name claims a harmless type, but its content is a program "
                                    "or a web page.", "attachments", attachment.filename))
        elif last in RISKY_EXTENSIONS or sniffed in DANGEROUS_CONTENT:
            findings.append(Finding("internal", CHECK, "fail", "high", 0.8,
                                    "An attachment is a type that can run code or open a web page "
                                    "(for example a fake login form).", "attachments", attachment.filename))
        elif last in EXPECTED_TYPE and sniffed and sniffed != EXPECTED_TYPE[last]:
            findings.append(Finding("internal", CHECK, "warn", "medium", 0.7,
                                    "An attachment's content does not match the type its name claims.",
                                    "attachments", attachment.filename))
        elif not last:
            findings.append(Finding("internal", CHECK, "warn", "low", 0.5,
                                    "An attachment has no file extension, which hides its type from the reader.",
                                    "attachments", attachment.filename))

    if findings:
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        return [min(findings, key=lambda f: order[f.severity])]
    return [Finding("internal", CHECK, "pass", "low", 0.9,
                    f"{len(email.attachments)} attachment(s), none with a risky or disguised file type.",
                    "attachments")]
