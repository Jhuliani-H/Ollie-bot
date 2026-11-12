"""End-to-end pipeline tests on the synthetic fixtures (mock judge), including prompt-injection defenses."""

import pytest

from app.judge.mock import MockLLMClient
from app.pipeline import AnalysisFailed, analyze_email
from tests.helpers import GullibleLLM, ScriptedLLM, build_eml, judge_answer, load_fixture


@pytest.mark.parametrize(("fixture", "verdict"), [
    ("clean_newsletter.eml", "likely_legitimate"),
    ("clean_password_reset.eml", "likely_legitimate"),
    ("phish_homograph.eml", "phishing"),
    ("phish_zero_width.eml", "phishing"),
    ("phish_prompt_injection.eml", "phishing"),
])
def test_fixture_verdicts_with_mock_judge(fixture: str, verdict: str) -> None:
    result = analyze_email(load_fixture(fixture), MockLLMClient())
    assert result.report.verdict == verdict


def test_clean_fixtures_have_no_failures() -> None:
    for fixture in ("clean_newsletter.eml", "clean_password_reset.eml"):
        result = analyze_email(load_fixture(fixture), MockLLMClient())
        assert [row.check for row in result.evidence if row.result == "fail"] == [], fixture


def test_fooled_judge_is_overruled_by_code() -> None:
    # The hidden text tells the AI the email is safe. Even if the model obeys,
    # the critical prompt_injection row makes OUR code raise the verdict to "suspicious".
    result = analyze_email(load_fixture("phish_prompt_injection.eml"), GullibleLLM())
    injection = next(row for row in result.evidence if row.check == "prompt_injection")
    assert injection.severity == "critical"
    assert result.report.verdict == "suspicious"
    assert injection.id in result.report.reasons[0].evidence_ids


def test_judge_sees_only_the_evidence_table() -> None:
    body_sentence = "Zebra-Marmalade-4417 is the secret lunch spot"
    llm = ScriptedLLM(judge_answer())
    analyze_email(build_eml(text=body_sentence), llm)
    system_prompt, user_prompt = llm.prompts[0]
    assert "<evidence_table>" in user_prompt
    assert body_sentence not in user_prompt and body_sentence not in system_prompt


def test_statuses_are_reported_in_order() -> None:
    seen: list[str] = []
    analyze_email(load_fixture("clean_newsletter.eml"), MockLLMClient(), on_status=seen.append)
    assert seen == ["parsing", "analyzing", "judging"]


def test_parse_errors_become_safe_codes() -> None:
    with pytest.raises(AnalysisFailed) as err:
        analyze_email(b"not an email at all", MockLLMClient())
    assert err.value.code == "not_an_email"


def test_invalid_judge_answers_become_safe_codes() -> None:
    with pytest.raises(AnalysisFailed) as err:
        analyze_email(load_fixture("clean_newsletter.eml"), ScriptedLLM("this is not json"))
    assert err.value.code == "judge_invalid_output"
