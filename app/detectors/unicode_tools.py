"""Unicode helpers: invisible characters, alphabets ("scripts") and look-alike letters.

Where this sits in the pipeline: shared by the zero-width, bidi, homoglyph
and IDN detectors, and by ``evidence.py`` when it sanitizes excerpts.
"""

import unicodedata

# Characters with no width: they are invisible but split words for filters.
ZERO_WIDTH: frozenset[str] = frozenset({
    "\u200b",  # zero width space
    "\u200c",  # zero width non-joiner
    "\u200d",  # zero width joiner
    "\u2060",  # word joiner
    "\ufeff",  # zero width no-break space / BOM
    "\u00ad",  # soft hyphen
    "\u034f",  # combining grapheme joiner
    "\u180e",  # mongolian vowel separator
})
# The zero-width characters that have no legitimate reason to sit INSIDE a Latin word.
# (Soft hyphens do, as hyphenation hints, so they are excluded.)
WORD_SPLITTERS: frozenset[str] = frozenset({"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"})

# Bidirectional overrides and isolates can flip the displayed order of text,
# e.g. making "invoice\u202efdp.exe" display as "invoiceexe.pdf".
BIDI_OVERRIDES: frozenset[str] = frozenset({"\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
                                            "\u2066", "\u2067", "\u2068", "\u2069"})
# Direction marks: invisible, but normal in Arabic/Hebrew text.
BIDI_MARKS: frozenset[str] = frozenset({"\u200e", "\u200f", "\u061c"})

# Common Cyrillic, Greek and Armenian letters that look like Latin ones (a small "confusables" table).
_CONFUSABLES = str.maketrans({
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t",
    "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w",
    "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "ω": "w", "ɡ": "g", "ɩ": "i", "ı": "i",
    "ո": "n", "օ": "o", "ս": "u", "հ": "h", "ց": "g", "զ": "q", "ա": "w",
    "0": "o", "1": "l",
})
# Scripts whose letters are used to imitate Latin ones.
LOOKALIKE_SCRIPTS: frozenset[str] = frozenset({"CYRILLIC", "GREEK", "ARMENIAN"})


def is_invisible(ch: str) -> bool:
    """True for characters that render as nothing.

    Covers zero-width and direction characters, all Unicode "format" characters
    (category Cf, including the U+E0000 "tag" block), and variation selectors.
    Attackers sprinkle variation selectors between letters ("Coin\\U000E0139base")
    so that the name looks normal but matches no filter.
    """
    code = ord(ch)
    return (ch in ZERO_WIDTH or ch in BIDI_OVERRIDES or ch in BIDI_MARKS
            or 0xFE00 <= code <= 0xFE0F or 0xE0100 <= code <= 0xE01EF
            or unicodedata.category(ch) == "Cf")


def strip_invisible(text: str) -> str:
    """Remove every invisible character, so "Pass\\u200bword" becomes "Password"."""
    return "".join(ch for ch in text if not is_invisible(ch))


def scripts_in(text: str) -> set[str]:
    """Which alphabets the letters of ``text`` come from, e.g. {"LATIN", "CYRILLIC"}.

    Example:
        >>> sorted(scripts_in("pаypal"))   # the second letter is Cyrillic
        ['CYRILLIC', 'LATIN']
    """
    return {unicodedata.name(ch, "UNKNOWN").split(" ")[0] for ch in text if ch.isalpha()}


def is_mixed_script(word: str) -> bool:
    """True if a word mixes Latin letters with Cyrillic, Greek or Armenian ones (a homoglyph trick)."""
    scripts = scripts_in(word)
    return "LATIN" in scripts and bool(scripts & LOOKALIKE_SCRIPTS)


def skeleton(text: str) -> str:
    """Map look-alike characters to plain Latin so "pаypаl" and "paypal" compare equal.

    Also removes invisible characters and accents ("é" -> "e") and lower-cases.

    Example:
        >>> skeleton("PАYPАL")
        'paypal'
    """
    decomposed = unicodedata.normalize("NFKD", strip_invisible(text).lower())
    without_accents = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    return without_accents.translate(_CONFUSABLES)
