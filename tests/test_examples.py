"""Regression tests on the real example emails in examples/raw_datasets/.

These are real-world samples (30 phishing, 20 legitimate). They check that
the parser and detectors survive messy real mail, and guard against detector
changes that quietly make results worse. Skipped if the folder is missing.
"""

from pathlib import Path

import pytest

from app.config import PROJECT_ROOT
from app.judge.mock import MockLLMClient
from app.pipeline import analyze_email

EXAMPLES_DIR = PROJECT_ROOT / "examples" / "raw_datasets"
EXAMPLES = sorted(EXAMPLES_DIR.rglob("*.eml")) if EXAMPLES_DIR.is_dir() else []
pytestmark = pytest.mark.skipif(not EXAMPLES, reason="examples/raw_datasets not found")


def label(path: Path) -> str:
    """Ground truth from the folder name."""
    return "phishing" if "phish" in path.parent.name else "valid"


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda p: p.name)
def test_example_runs_through_the_pipeline(path: Path) -> None:
    result = analyze_email(path.read_bytes(), MockLLMClient())
    ids = [row.id for row in result.evidence]
    assert len(ids) == len(set(ids)) >= 17
    assert all(row.excerpt is None or len(row.excerpt) <= 200 for row in result.evidence)


def test_mock_accuracy_does_not_regress() -> None:
    # The mock judge is a fixed rule, so this measures the DETECTORS. It scored
    # 47/50 when written; a big drop means a detector change broke something.
    correct = 0
    for path in EXAMPLES:
        verdict = analyze_email(path.read_bytes(), MockLLMClient()).report.verdict
        correct += (verdict != "likely_legitimate") == (label(path) == "phishing")
    assert correct / len(EXAMPLES) >= 0.85, f"only {correct}/{len(EXAMPLES)} correct"
