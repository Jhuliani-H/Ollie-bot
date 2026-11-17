"""Local Tesseract adapter. Bounded image decoding; no URLs, model, or image persistence."""
import csv
import io
import shutil
import subprocess
import warnings

from app.visual.checker import OCRResult

MAX_PIXELS = 16_000_000
MAX_IMAGE_BYTES = 6 * 1024 * 1024


def read_screenshot(data: bytes) -> OCRResult:
    if len(data) > MAX_IMAGE_BYTES:
        return OCRResult("invalid_image")
    try:
        from PIL import Image
    except ImportError:
        return OCRResult("unavailable")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as image:
                if image.format not in ("PNG", "JPEG") or image.width * image.height > MAX_PIXELS:
                    return OCRResult("invalid_image")
                image.load()
                output = io.BytesIO()
                image.convert("RGB").save(output, format="PNG")
    except Exception:
        return OCRResult("invalid_image")
    executable = shutil.which("tesseract")
    if not executable:
        return OCRResult("unavailable")
    try:
        result = subprocess.run([executable, "stdin", "stdout", "-l", "eng", "--psm", "11", "tsv"],
                                input=output.getvalue(), capture_output=True, timeout=15, check=False)
    except subprocess.TimeoutExpired:
        return OCRResult("timeout")
    except OSError:
        return OCRResult("unavailable")
    if result.returncode:
        return OCRResult("unavailable")
    tokens, confidences = [], []
    for row in csv.DictReader(io.StringIO(result.stdout.decode("utf-8", errors="replace")), delimiter="\t"):
        try:
            confidence = float(row["conf"]) / 100
            text = row["text"].strip()
        except (ValueError, TypeError, KeyError):
            continue
        if text and confidence >= .6:
            tokens.append(text)
            confidences.append(confidence)
        if len(tokens) >= 10000:
            break
    return OCRResult("ok", " ".join(tokens), sum(confidences) / max(1, len(confidences)))
