"""Safety limits for parsing untrusted .eml files.

Where this sits in the pipeline: used by ``parser.py`` (step 1 of the
pipeline). An email is attacker-controlled input. Without limits, a crafted
file could make the parser use huge amounts of memory or CPU (thousands of
nested MIME parts, a 500 MB "text" part, a million links). Every limit here
has a matching test in tests/test_parser.py.

Two kinds of limits:
- HARD limits reject the file with a ParseError (it is too big or too complex
  to parse safely at all).
- SOFT limits stop reading at a cap and record what was skipped in
  ``ParsedEmail.limits_hit``; a detector turns that into an evidence row,
  because a legitimate email practically never hits them.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class ParseLimits:
    """All parser limits in one place. Tests create smaller ones to trigger them cheaply.

    Example:
        >>> ParseLimits(max_depth=3).max_depth
        3
    """

    # --- hard limits (ParseError) ---
    max_bytes: int = 10 * 1024 * 1024  # same as the upload limit in the API contract
    # Counted in the raw bytes BEFORE parsing: Python's email parser descends
    # into nested multiparts recursively, so a file with thousands of nested
    # parts could crash it. Real emails have a handful.
    max_multipart_declarations: int = 200

    # --- soft limits (recorded in limits_hit) ---
    max_depth: int = 10  # MIME nesting levels we descend into
    max_parts: int = 500  # leaf parts we look at
    max_headers: int = 1000
    max_text_chars: int = 1_000_000  # per decoded text part
    max_links: int = 2_000
    max_html_stack: int = 512  # open HTML elements tracked at once
    sniff_bytes: int = 512  # bytes of each attachment kept to identify its real type


DEFAULT_LIMITS = ParseLimits()
