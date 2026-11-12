"""The report must be understandable by a non-technical reader.

Covers: the system prompt's audience rules and glossary, the jargon detector,
the one-time plain-language rewrite in the judge, and the text our own code
writes (safety rule, mock judge).
"""

import json
from pathlib import Path

import pytest

from app.config import PROJECT_ROOT
from app.detectors import run_detectors
from app.judge.judge import apply_critical_downgrade, load_system_prompt, run_judge
from app.judge.mock import MockLLMClient
from app.judge.plain_language import CHECK_MEANINGS, find_jargon
from app.models import EvidenceRow, JudgeOutput, Reason, Report
from app.parsing import parse_email
from app.pipeline import analyze_email
from tests.helpers import FIXTURES, SequenceLLM, written_answer

EXAMPLES = sorted((PROJECT_ROOT / "examples" / "raw_datasets").rglob("*.eml"))
EMAILS = sorted(FIXTURES.glob("*.eml")) + EXAMPLES
EVIDENCE = [EvidenceRow(id="E01", category="external", check="dmarc", result="fail", severity="high",
                        confidence=0.9, summary="DMARC failed.", location="header:Authentication-Results")]
PLAIN = "This email pretends to be from your bank, but it was sent by someone else."


def text_of(answer: str) -> str:
    return json.loads(answer)["summary"]


# --- the instructions -----------------------------------------------------------

def test_every_check_the_detectors_produce_has_a_plain_meaning() -> None:
    checks = {f.check for path in EMAILS for f in run_detectors(parse_email(path.read_bytes()))}
    samples = json.loads((PROJECT_ROOT / "scripts" / "sample_evidence.json").read_text(encoding="utf-8"))
    checks |= {row["check"] for name, sample in samples.items() if not name.startswith("_") for row in sample["evidence"]}
    assert sorted(checks - set(CHECK_MEANINGS)) == []


def test_system_prompt_targets_a_non_technical_reader() -> None:
    prompt = load_system_prompt()
    assert "no technical background" in prompt
    assert "{{" not in prompt  # the glossary placeholder was filled in
    for check, item in CHECK_MEANINGS.items():
        assert f'"{check}": {item.looks_at}' in prompt


def test_meanings_themselves_are_plain() -> None:
    for item in CHECK_MEANINGS.values():
        sample = JudgeOutput(verdict="phishing", confidence="low", summary=item.looks_at,
                             reasons=[Reason(text=item.if_problem, evidence_ids=["E01"])],
                             recommended_action="Delete it.")
        assert find_jargon(sample) == [], item


# --- the jargon detector ------------------------------------------------------------

@pytest.mark.parametrize("text", [
    "The SPF check failed.", "DKIM did not verify.", "The sender's domain is new.", "Hidden HTML text.",
    "It contains U+200B characters.", "The reply_to_mismatch check failed.", "As shown in E04, it is fake.",
    "The From header is forged.", "It uses punycode.", "The URL is an IP address.", "See the evidence table.",
])
def test_technical_words_are_detected(text: str) -> None:
    sample = JudgeOutput(verdict="phishing", confidence="high", summary=text,
                         reasons=[Reason(text="Fine.", evidence_ids=["E01"])], recommended_action="Delete it.")
    assert find_jargon(sample) != []


def test_plain_text_passes() -> None:
    sample = JudgeOutput(verdict="phishing", confidence="high", summary=PLAIN,
                         reasons=[Reason(text="A link shows one web address but leads somewhere else.",
                                         evidence_ids=["E01"])],
                         recommended_action="Do not click the links. Delete the email.")
    assert find_jargon(sample) == []


# --- the one-time rewrite ---------------------------------------------------------------

def test_technical_answer_is_rewritten_once() -> None:
    technical = written_answer("DMARC failed for the domain MARKER-FROM-MODEL.")
    llm = SequenceLLM([technical, written_answer(PLAIN)])
    report = run_judge(EVIDENCE, 50, llm)
    assert report.summary == PLAIN
    assert len(llm.prompts) == 2
    second_prompt = llm.prompts[1][1]
    assert "technical words" in second_prompt and "SPF / DKIM / DMARC" in second_prompt
    assert "MARKER-FROM-MODEL" not in second_prompt  # never echo the model's text back


def test_plain_answer_needs_no_rewrite() -> None:
    llm = SequenceLLM([written_answer(PLAIN)])
    assert run_judge(EVIDENCE, 50, llm).summary == PLAIN
    assert len(llm.prompts) == 1


def test_still_technical_rewrite_keeps_the_clearer_answer() -> None:
    slightly = written_answer("The sender's domain looks fake.")  # one kind of jargon
    worse = written_answer("SPF and DKIM failed; the HTML hides a URL.")  # several kinds
    assert run_judge(EVIDENCE, 50, SequenceLLM([slightly, worse])).summary == text_of(slightly)


def test_broken_rewrite_falls_back_to_the_first_answer() -> None:
    technical = written_answer("DMARC failed.")
    report = run_judge(EVIDENCE, 50, SequenceLLM([technical, "not json"]))
    assert report.summary == "DMARC failed."  # wording never fails an analysis


def test_wording_never_causes_a_third_call() -> None:
    llm = SequenceLLM(["not json", written_answer("DMARC failed.")])
    assert run_judge(EVIDENCE, 50, llm).summary == "DMARC failed."
    assert len(llm.prompts) == 2


# --- text written by our own code -------------------------------------------------------------

def test_safety_rule_message_is_plain() -> None:
    critical = [EvidenceRow(id="E01", category="internal", check="prompt_injection", result="fail",
                            severity="critical", confidence=0.95, summary="s", location="body")]
    report = Report(verdict="likely_legitimate", confidence="high", summary=PLAIN,
                    reasons=[Reason(text="Looks normal.", evidence_ids=["E01"])],
                    recommended_action="Nothing to do.", provider="x", model="y", rule_score=40)
    downgraded = apply_critical_downgrade(report, critical)
    assert downgraded.verdict == "suspicious"
    assert find_jargon(downgraded) == []


@pytest.mark.parametrize("path", EMAILS, ids=lambda p: Path(p).name)
def test_mock_reports_are_plain(path: Path) -> None:
    report = analyze_email(path.read_bytes(), MockLLMClient()).report
    assert find_jargon(report) == [], report
