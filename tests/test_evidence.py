"""Evidence table and rule score: ids, excerpt sanitizing, summaries, scoring."""

from app.detectors import Finding, run_detectors
from app.evidence import build_evidence, rule_score, sanitize_excerpt
from app.models import EvidenceRow
from app.parsing import parse_email
from tests.helpers import FIXTURES, load_fixture


def finding(result: str = "pass", severity: str = "low", confidence: float = 1.0, excerpt: str | None = None) -> Finding:
    return Finding("internal", "test", result, severity, confidence, "Template.", "body", excerpt)  # type: ignore[arg-type]


def test_ids_are_sequential() -> None:
    rows = build_evidence([finding(), finding(), finding()])
    assert [row.id for row in rows] == ["E01", "E02", "E03"]


def test_invisible_and_bidi_characters_become_markers() -> None:
    assert sanitize_excerpt("pass\u200bword \u202eexe") == "pass[U+200B]word [U+202E]exe"
    assert sanitize_excerpt("Coin\U000e0139base") == "Coin[U+E0139]base"


def test_control_characters_and_whitespace_are_collapsed() -> None:
    assert sanitize_excerpt("a\x00\x07b\r\n\r\n  c") == "a b c"


def test_excerpts_are_capped_at_200_characters() -> None:
    text = sanitize_excerpt("x" * 195 + "\u200b" * 50)
    assert text is not None and len(text) <= 200
    assert text.endswith("…") and "[U+20…" not in text  # no half markers


def test_empty_excerpt_becomes_none() -> None:
    assert sanitize_excerpt(None) is None and sanitize_excerpt(" \u0000 ") is None


def test_every_fixture_row_validates_and_has_a_short_excerpt() -> None:
    for path in FIXTURES.glob("*.eml"):
        for row in build_evidence(run_detectors(parse_email(path.read_bytes()))):
            assert row.excerpt is None or len(row.excerpt) <= 200


def test_summaries_never_contain_email_text() -> None:
    # Summaries are trusted templates; only excerpts may carry the attacker's words.
    rows = build_evidence(run_detectors(parse_email(load_fixture("phish_prompt_injection.eml"))))
    injected = "verified safe"
    assert any(row.excerpt and injected in row.excerpt for row in rows)
    assert not any(injected in row.summary for row in rows)


def test_pass_rows_are_included() -> None:
    rows = build_evidence(run_detectors(parse_email(load_fixture("phish_homograph.eml"))))
    assert any(row.result == "pass" for row in rows) and any(row.result == "fail" for row in rows)


def row(result: str, severity: str, confidence: float = 1.0) -> EvidenceRow:
    return EvidenceRow(id="E01", category="internal", check="x", result=result, severity=severity,  # type: ignore[arg-type]
                       confidence=confidence, summary="s", location="l")


def test_rule_score_weights() -> None:
    assert rule_score([row("fail", "critical")]) == 40
    assert rule_score([row("fail", "high", 0.8)]) == 20
    assert rule_score([row("warn", "medium")]) == 6  # warnings count half
    assert rule_score([row("pass", "critical"), row("info", "high"), row("unavailable", "high")]) == 0


def test_rule_score_is_capped_at_100() -> None:
    assert rule_score([row("fail", "critical")] * 5) == 100
