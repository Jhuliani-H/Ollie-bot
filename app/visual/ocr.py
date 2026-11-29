"""Local OCR adapter: reads the words in a screenshot of a rendered email with Tesseract.

Where this sits: the visual checker calls ``read_screenshot()`` with a picture of the
message body (from the Chrome extension via POST /v1/visual-checks, or from the
/visual-test page via demo.py). checker.compare_view() then compares the words with
the parsed email. Nothing is fetched, no model is downloaded, and the image is never
written to disk: each piece is piped to the local ``tesseract`` program.

How the picture is read, and why (each choice was measured on the 55 example emails):
- In horizontal strips of about 1,500 px, cut in the blank gaps between lines of text
  so no line is sliced in half. A whole long email in one Tesseract run is slow enough
  to hit the time limit, and then every word was lost.
- Enlarged 2x (Lanczos), in colour. Screenshot text is usually 12-16 px tall, smaller
  than Tesseract is tuned for. Colour is kept because Tesseract judges each colour
  channel separately; red text on a dark background fades in a grayscale copy.
- Twice per strip, then merged word by word: once with Tesseract's default brightness
  cut-off (one per picture) and once with local cut-offs (``thresholding_method=1``).
  The default misses medium-bright text on dark sections next to white areas; local
  cut-offs miss some coloured text the default reads. Where both readings found a word
  in the same place, the more confident one is kept.
- With time limits per Tesseract run and for the whole picture. If time runs out, the
  words already read are kept and the result is marked incomplete (``complete=False``)
  instead of being thrown away.
"""
import csv
import io
import os
import shutil
import subprocess
import time
import warnings
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

from app.visual.checker import OCRResult

# Limits for screenshots uploaded by clients (POST /v1/visual-checks).
MAX_PIXELS = 16_000_000
MAX_IMAGE_BYTES = 6 * 1024 * 1024
# A real screenshot is never this long on any side; refusing more also bounds the
# number of strips (and Tesseract runs) a single picture can cause.
MAX_SIDE = 20_000

STRIP_HEIGHT = 1_500
# Enlarge only normal-resolution pictures. Captures from high-resolution (2x) screens
# are wider than this and already have large enough text.
UPSCALE_MAX_WIDTH = 1_200
UPSCALE_FACTOR = 2
RUN_TIMEOUT_SECONDS = 15
TOTAL_TIMEOUT_SECONDS = 60
MIN_CONFIDENCE = 0.6
MAX_WORDS = 10_000

# The first bytes of every PNG and JPEG file. Checked before anything else, so a file
# that is not an image is refused even when Pillow is not installed.
_PNG_SIGNATURE = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
_JPEG_SIGNATURE = bytes([0xFF, 0xD8, 0xFF])
# A pixel counts as "ink" when it differs this much from its left neighbour. Rows with
# no ink (any single solid colour) are safe places to cut between strips.
_INK_CONTRAST = 40
# --psm 11: find as much text as possible, in any layout (emails mix columns, buttons
# and banners).
_BASE_ARGS = ("stdin", "stdout", "-l", "eng", "--psm", "11")
_PASSES = (
    (),  # Tesseract's default brightness cut-off
    ("-c", "thresholding_method=1"),  # local (adaptive) cut-offs; needs Tesseract 5
)
# Two words from different readings are "the same word" when their boxes overlap by
# more than this share of the smaller box.
_SAME_SPOT = 0.5
_BAND = 64  # px; vertical bucket size for finding overlapping words quickly


class _Word(NamedTuple):
    text: str
    confidence: float
    left: int
    top: int
    width: int
    height: int


class _TesseractFailed(Exception):
    """Tesseract could not start or exited with an error."""


def find_tesseract() -> str | None:
    """Locate the tesseract program.

    Looks on PATH first, then in the standard Windows install folders, because the
    usual Windows installer (UB Mannheim, also used by winget) does not add itself
    to PATH.

    Returns:
        The full path of the program, or None if it is not installed.
    """
    found = shutil.which("tesseract")
    if found:
        return found
    for base in (os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
        if not base:
            continue
        for folder in (Path(base) / "Tesseract-OCR", Path(base) / "Programs" / "Tesseract-OCR"):
            candidate = folder / "tesseract.exe"
            if candidate.is_file():
                return str(candidate)
    return None


def is_png_or_jpeg(data: bytes) -> bool:
    """Whether the bytes start like a PNG or JPEG file. A cheap first check; nothing is decoded.

    Example:
        >>> is_png_or_jpeg(b"not an image")
        False
    """
    return data.startswith((_PNG_SIGNATURE, _JPEG_SIGNATURE))


def read_screenshot(data: bytes, max_bytes: int = MAX_IMAGE_BYTES) -> OCRResult:
    """Read the words in a PNG or JPEG screenshot.

    Args:
        data: The image file's bytes. Untrusted: size, type and pixel count are checked.
        max_bytes: Largest accepted file size. The default suits uploaded screenshots;
            demo.py passes a larger value for the preview picture it makes itself
            (its pixel count is still limited by MAX_PIXELS).

    Returns:
        OCRResult with status "ok" (words in ``text`` in reading order, average
        confidence in ``confidence``, ``complete=False`` if only part of the picture
        could be read), or "invalid_image", "unavailable" (Pillow or Tesseract missing
        or failing), or "timeout" (nothing could be read in time).

    Example:
        >>> read_screenshot(b"not an image").status
        'invalid_image'
    """
    if len(data) > max_bytes or not is_png_or_jpeg(data):
        return OCRResult("invalid_image")
    try:
        from PIL import Image
    except ImportError:
        return OCRResult("unavailable")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as image:
                # The size is known from the header, before any pixels are decoded.
                if (image.format not in ("PNG", "JPEG") or image.width * image.height > MAX_PIXELS
                        or max(image.width, image.height) > MAX_SIDE):
                    return OCRResult("invalid_image")
                image.load()
                rgb = image.convert("RGB")
    except Exception:
        return OCRResult("invalid_image")
    executable = find_tesseract()
    if not executable:
        return OCRResult("unavailable")
    try:
        strips = _read_strips(rgb, executable)
    except _TesseractFailed:
        return OCRResult("unavailable")
    if all(words is None for words in strips):
        return OCRResult("timeout")
    tokens: list[str] = []
    confidences: list[float] = []
    complete = True
    for words in strips:
        if words is None:  # neither reading of this strip finished in time
            complete = False
            continue
        for word in words:
            if len(tokens) >= MAX_WORDS:
                complete = False
                break
            tokens.append(word.text)
            confidences.append(word.confidence)
    return OCRResult("ok", " ".join(tokens), sum(confidences) / max(1, len(confidences)), complete)


def _read_strips(image, executable: str) -> list[list[_Word] | None]:
    """OCR each strip of an RGB image twice and merge. None marks a strip that ran out of time."""
    from PIL import Image

    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    scale = UPSCALE_FACTOR if image.width <= UPSCALE_MAX_WIDTH else 1
    if image.height > STRIP_HEIGHT:
        bounds = strip_bounds(_ink_profile(image.convert("L")), image.height, STRIP_HEIGHT)
    else:
        bounds = [(0, image.height)]
    # Each Tesseract gets one thread; parallelism comes from running several at once.
    env = {**os.environ, "OMP_THREAD_LIMIT": "1"}

    def prepare(bound: tuple[int, int]) -> bytes:
        strip = image.crop((0, bound[0], image.width, bound[1]))
        if scale != 1:
            # Lanczos measured best overall on the example emails. Bicubic and bilinear
            # each read one faint line better but lost more words (mostly web addresses).
            strip = strip.resize((strip.width * scale, strip.height * scale), Image.Resampling.LANCZOS)
        png = io.BytesIO()
        strip.save(png, format="PNG")
        return png.getvalue()

    def run(job: tuple[bytes, tuple[str, ...]]) -> list[_Word] | None:
        png, extra_args = job
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        try:
            result = subprocess.run([executable, *_BASE_ARGS, *extra_args, "tsv"], input=png, capture_output=True,
                                    timeout=min(RUN_TIMEOUT_SECONDS, remaining), check=False, env=env)
        except subprocess.TimeoutExpired:
            return None
        except OSError:
            raise _TesseractFailed() from None
        if result.returncode:
            raise _TesseractFailed()
        return _confident_words(result.stdout)

    workers = max(1, min(4, os.cpu_count() or 1, len(bounds) * len(_PASSES)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        pngs = list(pool.map(prepare, bounds))
        readings = list(pool.map(run, [(png, extra) for png in pngs for extra in _PASSES]))
    strips: list[list[_Word] | None] = []
    for index in range(len(bounds)):
        finished = [r for r in readings[index * len(_PASSES):(index + 1) * len(_PASSES)] if r is not None]
        strips.append(reading_order(merge_readings(finished)) if finished else None)
    return strips


def _confident_words(tsv: bytes) -> list[_Word]:
    """Words from Tesseract's TSV output read with at least MIN_CONFIDENCE.

    Tokens with fewer than two letters or digits are dropped: single characters are
    what OCR most often invents from lines, bullets and picture texture (measured on
    the example emails: mostly runs of "0"), and they would show up as words that
    are "missing" from the email. Real one-letter words carry no signal there.
    """
    words = []
    # QUOTE_NONE: Tesseract's TSV never quotes fields. With csv's default, a word that
    # contains a double quote (like "R") opened a "quoted field" that swallowed the
    # following rows, turning their numbers (conf 96, line 5, ...) into fake words.
    rows = csv.DictReader(io.StringIO(tsv.decode("utf-8", errors="replace")), delimiter="\t",
                          quoting=csv.QUOTE_NONE)
    for row in rows:
        try:
            confidence = float(row["conf"]) / 100
            text = row["text"].strip()
            box = int(row["left"]), int(row["top"]), int(row["width"]), int(row["height"])
        except (ValueError, TypeError, KeyError, AttributeError):
            continue  # malformed rows; non-word rows have conf -1 and are dropped below
        if confidence >= MIN_CONFIDENCE and sum(character.isalnum() for character in text) >= 2:
            words.append(_Word(text, confidence, *box))
    return words


def _overlap(a: _Word, b: _Word) -> float:
    """Shared area of two word boxes, as a share of the smaller box (0.0 to 1.0)."""
    width = min(a.left + a.width, b.left + b.width) - max(a.left, b.left)
    height = min(a.top + a.height, b.top + b.height) - max(a.top, b.top)
    if width <= 0 or height <= 0:
        return 0.0
    return width * height / max(1, min(a.width * a.height, b.width * b.height))


def merge_readings(readings: list[list[_Word]]) -> list[_Word]:
    """Combine several readings of the same strip into one list of words.

    Words found by only one reading are all kept. Where readings found a word in
    the same spot, the more confident version is kept, so a word is never counted
    twice.

    Args:
        readings: One word list per Tesseract run over the same image (same coordinates).

    Returns:
        The merged words, in no particular order (see reading_order).
    """
    if not readings:
        return []
    merged = list(readings[0])
    # Bucket words by vertical position so each new word is only compared with
    # nearby words, not every word of the strip.
    nearby: defaultdict[int, list[int]] = defaultdict(list)

    def bands(word: _Word) -> range:
        return range(word.top // _BAND, (word.top + word.height) // _BAND + 1)

    for position, word in enumerate(merged):
        for band in bands(word):
            nearby[band].append(position)
    for reading in readings[1:]:
        for word in reading:
            candidates = {position for band in bands(word) for position in nearby[band]}
            same = [position for position in candidates if _overlap(merged[position], word) > _SAME_SPOT]
            if not same:
                merged.append(word)
                for band in bands(word):
                    nearby[band].append(len(merged) - 1)
            elif len(same) == 1 and word.confidence > merged[same[0]].confidence:
                merged[same[0]] = word
    return merged


def reading_order(words: list[_Word]) -> list[_Word]:
    """Sort words into lines from top to bottom, each line from left to right.

    A word joins the current line when its vertical centre is within half a line
    height of the line's first word.
    """
    lines: list[tuple[float, int, list[_Word]]] = []
    for word in sorted(words, key=lambda w: w.top + w.height / 2):
        centre = word.top + word.height / 2
        if lines and abs(centre - lines[-1][0]) <= max(lines[-1][1], word.height) / 2:
            lines[-1][2].append(word)
        else:
            lines.append((centre, word.height, [word]))
    return [word for _, _, line in lines for word in sorted(line, key=lambda w: w.left)]


def _ink_profile(gray) -> list[int]:
    """How much "ink" each pixel row of a grayscale image has (0-255).

    Ink is horizontal contrast, so 0 means one solid colour across the whole row,
    including rows inside a coloured banner with no text.
    """
    from PIL import Image, ImageChops

    width, height = gray.size
    if width < 2:
        return [0] * height
    contrast = ImageChops.difference(gray.crop((1, 0, width, height)), gray.crop((0, 0, width - 1, height)))
    ink = contrast.point([0] * (_INK_CONTRAST + 1) + [255] * (255 - _INK_CONTRAST))
    # Shrinking to 1 px wide averages each row in one fast step.
    return list(ink.resize((1, height), Image.Resampling.BOX).tobytes())


def strip_bounds(ink: list[int], height: int, strip_height: int = STRIP_HEIGHT) -> list[tuple[int, int]]:
    """Split rows 0..height into strips of at most ``strip_height`` rows, cutting in blank gaps.

    Each cut is the emptiest row in the lower half of the strip; if that row is blank,
    the cut moves to the middle of its blank gap so both strips keep a margin.

    Args:
        ink: Ink amount per row (see _ink_profile), ``height`` values.
        height: Number of rows.
        strip_height: Largest strip.

    Returns:
        (top, bottom) pairs that cover every row exactly once, in order.

    Example:
        >>> strip_bounds([5, 5, 0, 0, 0, 5, 5, 5], 8, strip_height=5)
        [(0, 3), (3, 8)]
    """
    bounds: list[tuple[int, int]] = []
    top = 0
    while height - top > strip_height:
        low, high = top + strip_height // 2, top + strip_height
        cut = min(range(low, high + 1), key=lambda row: (ink[row], high - row))
        if ink[cut] == 0:
            first = last = cut
            while first > low and ink[first - 1] == 0:
                first -= 1
            while last < high and ink[last + 1] == 0:
                last += 1
            cut = (first + last) // 2
        bounds.append((top, cut))
        top = cut
    bounds.append((top, height))
    return bounds
