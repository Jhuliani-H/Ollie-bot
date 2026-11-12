"""The .eml parser: raw bytes in, a structured ParsedEmail out (pipeline step 1)."""

from app.parsing.limits import DEFAULT_LIMITS, ParseLimits
from app.parsing.parser import Address, Attachment, HiddenText, Link, ParsedEmail, ParseError, parse_email

__all__ = [
    "DEFAULT_LIMITS", "ParseLimits", "Address", "Attachment", "HiddenText", "Link",
    "ParsedEmail", "ParseError", "parse_email",
]
