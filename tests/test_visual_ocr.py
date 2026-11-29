"""OCR adapter tests: strips, merging two readings, time limits, parsing, and real Tesseract.

Most tests replace Tesseract with a fake that answers per strip, so they run without
it installed and are fully deterministic. Tests that need Pillow or the real program
skip themselves when those are missing.
"""
import io
import random
import shutil
import subprocess
import sys
import threading
from collections import Counter

import pytest

from app.visual import ocr as ocr_module
from app.visual.checker import words
from app.visual.ocr import find_tesseract, merge_readings, read_screenshot, reading_order, strip_bounds

HEADER = ["level", "page_num", "block_num", "par_num", "line_num", "word_num",
          "left", "top", "width", "height", "conf", "text"]
LOCAL = ("-c", "thresholding_method=1")


def tsv(*entries: tuple[str, float]) -> bytes:
    """Tesseract-style TSV output for the given (text, confidence 0-100) words on one line."""
    rows = ["\t".join(HEADER), "\t".join(["1", "1", "0", "0", "0", "0", "0", "0", "100", "100", "-1", ""])]
    for number, (text, confidence) in enumerate(entries):
        rows.append("\t".join(["5", "1", "1", "1", "1", str(number + 1), str(number * 60), "0", "50", "10",
                               str(confidence), text]))
    return ("\n".join(rows) + "\n").encode()


def word(text: str, confidence: float, left: int, top: int, width: int = 50, height: int = 10):
    return ocr_module._Word(text, confidence, left, top, width, height)


# --------------------------------------------------------------------------- #
# Strip boundaries                                                            #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("seed", range(25))
def test_strips_cover_every_row_exactly_once(seed):
    rng = random.Random(seed)
    height = rng.randint(1, 8000)
    ink = [rng.choice([0, 0, 3, 80]) for _ in range(height)]
    bounds = strip_bounds(ink, height, strip_height=500)
    assert bounds[0][0] == 0 and bounds[-1][1] == height
    assert all(previous[1] == following[0] for previous, following in zip(bounds, bounds[1:]))
    assert all(0 < bottom - top <= 500 for top, bottom in bounds)


def test_strips_are_cut_in_blank_gaps_never_through_text():
    ink = ([80] * 30 + [0] * 20) * 100  # lines of text 30 rows tall, 20 blank rows between
    bounds = strip_bounds(ink, len(ink), strip_height=500)
    assert len(bounds) > 5
    assert all(ink[cut] == 0 for _, cut in bounds[:-1])


def test_strips_still_progress_without_any_blank_row():
    ink = [80] * 2000  # e.g. a photo: no blank rows anywhere
    assert strip_bounds(ink, 2000, strip_height=500) == [(0, 500), (500, 1000), (1000, 1500), (1500, 2000)]


# --------------------------------------------------------------------------- #
# Parsing, merging and ordering                                               #
# --------------------------------------------------------------------------- #


def test_tsv_with_double_quotes_is_parsed_word_by_word():
    # With csv's default quoting, '"Robert' swallowed the following rows into one fake word.
    output = tsv(('"Robert', 96), ('Harley"', 95), ("writes:", 95), ("Hello", 91), ("x", 99), ("blurry", 30))
    assert [w.text for w in ocr_module._confident_words(output)] == ['"Robert', 'Harley"', "writes:", "Hello"]


def test_merge_keeps_each_word_once_and_the_more_confident_reading():
    first = [word("Hello", .90, 0, 0), word("world", .70, 60, 0)]
    second = [word("world", .95, 61, 1), word("again", .80, 0, 40)]
    merged = merge_readings([first, second])
    assert sorted((w.text, w.confidence) for w in merged) == [("Hello", .9), ("again", .8), ("world", .95)]


def test_merge_does_not_add_a_word_that_covers_several_words():
    first = [word("to", .9, 0, 0, 20, 10), word("day", .9, 22, 0, 30, 10)]
    second = [word("today", .99, 0, 0, 52, 10)]
    assert [w.text for w in merge_readings([first, second])] == ["to", "day"]


def test_reading_order_is_lines_top_to_bottom_then_left_to_right():
    shuffled = [word("second", .9, 0, 40), word("world", .9, 60, 2), word("Hello", .9, 0, 0), word("line", .9, 70, 41)]
    assert [w.text for w in reading_order(shuffled)] == ["Hello", "world", "second", "line"]


# --------------------------------------------------------------------------- #
# Input checks and finding Tesseract                                          #
# --------------------------------------------------------------------------- #


def test_non_image_is_refused_even_without_pillow(monkeypatch):
    monkeypatch.setitem(sys.modules, "PIL", None)  # makes "from PIL import Image" fail
    assert read_screenshot(b"not an image").status == "invalid_image"
    assert read_screenshot(ocr_module._PNG_SIGNATURE + b"rest").status == "unavailable"


def test_overlong_side_is_refused():
    Image = pytest.importorskip("PIL.Image")
    buffer = io.BytesIO()
    Image.new("RGB", (10, ocr_module.MAX_SIDE + 1), "white").save(buffer, format="PNG")
    assert read_screenshot(buffer.getvalue()).status == "invalid_image"


def test_find_tesseract_checks_the_windows_install_folders(monkeypatch, tmp_path):
    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "program-files"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    assert find_tesseract() is None
    program = tmp_path / "local" / "Programs" / "Tesseract-OCR" / "tesseract.exe"
    program.parent.mkdir(parents=True)
    program.write_bytes(b"")
    assert find_tesseract() == str(program)


# --------------------------------------------------------------------------- #
# Strip reading with a fake Tesseract                                         #
# --------------------------------------------------------------------------- #


def three_band_png() -> bytes:
    """A picture with three bands of "text" (dark, mid-grey, light-grey stripes) and blank gaps.

    With STRIP_HEIGHT = 100 it is cut into exactly three strips, one band each, so the
    fake Tesseract can tell the strips apart by their darkest pixel.
    """
    from PIL import Image, ImageDraw

    image = Image.new("RGB", (300, 260), "white")
    draw = ImageDraw.Draw(image)
    for top, bottom, value in ((0, 60, 0), (90, 150, 100), (180, 260, 200)):
        for x in range(0, 300, 4):
            draw.rectangle((x, top, x + 1, bottom - 1), fill=(value, value, value))
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return buffer.getvalue()


class FakeTesseract:
    """Stands in for subprocess.run. ``answers`` maps band A/B/C to words, "timeout" or "error",
    or to {"default": ..., "local": ...} to answer the two readings differently."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []
        self.lock = threading.Lock()

    def __call__(self, args, input, timeout, env, **kwargs):
        from PIL import Image

        darkest = Image.open(io.BytesIO(input)).convert("L").getextrema()[0]
        band = "A" if darkest < 50 else "B" if darkest < 150 else "C"
        extra = tuple(args[7:-1])
        with self.lock:
            self.calls.append((band, extra, env.get("OMP_THREAD_LIMIT"), timeout))
        answer = self.answers[band]
        if isinstance(answer, dict):
            answer = answer["local" if extra else "default"]
        if answer == "timeout":
            raise subprocess.TimeoutExpired(args, timeout)
        if answer == "error":
            return subprocess.CompletedProcess(args, 1, b"", b"failed")
        return subprocess.CompletedProcess(args, 0, tsv(*answer), b"")


@pytest.fixture
def fake_tesseract(monkeypatch):
    pytest.importorskip("PIL.Image")
    monkeypatch.setattr(ocr_module, "STRIP_HEIGHT", 100)
    monkeypatch.setattr(ocr_module, "find_tesseract", lambda: "tesseract-for-tests")

    def install(answers):
        fake = FakeTesseract(answers)
        monkeypatch.setattr(ocr_module.subprocess, "run", fake)
        return fake

    return install


def test_each_strip_is_read_with_both_settings_and_merged(fake_tesseract):
    fake = fake_tesseract({"A": [("alpha", 95), ("first", 95)], "B": [("beta", 95)], "C": [("gamma", 95)]})
    result = read_screenshot(three_band_png())
    assert result.status == "ok" and result.complete
    assert result.text == "alpha first beta gamma"  # in order, and each word once despite two readings
    assert sorted(call[:2] for call in fake.calls) == sorted((band, extra) for band in "ABC" for extra in ((), LOCAL))
    assert {call[2] for call in fake.calls} == {"1"}  # one thread per Tesseract
    assert all(call[3] <= ocr_module.RUN_TIMEOUT_SECONDS for call in fake.calls)


def test_one_finished_reading_per_strip_is_enough(fake_tesseract):
    fake_tesseract({"A": {"default": [("alpha", 95)], "local": "timeout"},
                    "B": {"default": "timeout", "local": [("beta", 95)]},
                    "C": [("gamma", 95)]})
    result = read_screenshot(three_band_png())
    assert result.status == "ok" and result.complete
    assert result.text == "alpha beta gamma"


def test_time_limit_keeps_the_words_already_read(fake_tesseract):
    fake_tesseract({"A": [("alpha", 95), ("first", 95)], "B": "timeout", "C": "timeout"})
    result = read_screenshot(three_band_png())
    assert result.status == "ok" and not result.complete
    assert result.text == "alpha first"


def test_nothing_read_in_time_is_a_timeout(fake_tesseract):
    fake_tesseract({"A": "timeout", "B": "timeout", "C": "timeout"})
    assert read_screenshot(three_band_png()).status == "timeout"


def test_total_time_budget_stops_new_runs(fake_tesseract, monkeypatch):
    monkeypatch.setattr(ocr_module, "TOTAL_TIMEOUT_SECONDS", 0)
    fake = fake_tesseract({"A": [("alpha", 95)], "B": [("beta", 95)], "C": [("gamma", 95)]})
    assert read_screenshot(three_band_png()).status == "timeout"
    assert fake.calls == []


def test_tesseract_error_makes_ocr_unavailable(fake_tesseract):
    fake_tesseract({"A": [("alpha", 95)], "B": "error", "C": [("gamma", 95)]})
    assert read_screenshot(three_band_png()).status == "unavailable"


def test_word_limit_marks_the_result_incomplete(fake_tesseract, monkeypatch):
    monkeypatch.setattr(ocr_module, "MAX_WORDS", 2)
    fake_tesseract({"A": [("alpha", 95), ("first", 95)], "B": [("beta", 95)], "C": [("gamma", 95)]})
    result = read_screenshot(three_band_png())
    assert result.text == "alpha first" and not result.complete


# --------------------------------------------------------------------------- #
# Real Tesseract                                                              #
# --------------------------------------------------------------------------- #


def test_real_ocr_reads_every_line_of_a_tall_picture_exactly_once():
    Image = pytest.importorskip("PIL.Image")
    from PIL import ImageDraw, ImageFont

    if not find_tesseract():
        pytest.skip("Local Tesseract is not installed")
    nouns = ["apple", "bridge", "candle", "dolphin", "engine", "forest", "garden", "harbor", "island", "jacket",
             "kettle", "lantern", "meadow", "needle", "orange", "pepper", "rabbit", "saddle", "tunnel", "umbrella",
             "violin", "window", "yellow", "anchor", "basket", "castle", "desert", "feather", "guitar", "hammer"]
    image = Image.new("RGB", (900, 120 * len(nouns)), "white")
    draw = ImageDraw.Draw(image)
    font = ImageFont.load_default(size=28)  # bundled with Pillow: no OS-specific fonts needed
    for number, noun in enumerate(nouns):
        draw.text((30, 40 + 120 * number), f"Line {number + 1} says {noun}", font=font, fill="black")
    assert len(strip_bounds(ocr_module._ink_profile(image.convert("L")), image.height)) >= 3
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    result = read_screenshot(buffer.getvalue())
    assert result.status == "ok" and result.complete
    counts = Counter(words(result.text))
    assert {noun: counts[noun] for noun in nouns if counts[noun] != 1} == {}
