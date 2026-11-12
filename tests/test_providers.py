"""Provider adapter and factory tests. No real network calls."""

import json
import os
from pathlib import Path

import httpx
import pytest

from app.config import Settings
from app.judge import create_llm_client, run_judge
from app.judge.client import LLMError
from app.judge.mock import MockLLMClient
from app.judge.ollama_client import OllamaLLMClient
from app.models import EvidenceRow

SAMPLES = json.loads((Path(__file__).parent.parent / "scripts" / "sample_evidence.json").read_text(encoding="utf-8"))


def sample(name: str) -> tuple[list[EvidenceRow], int]:
    return [EvidenceRow(**r) for r in SAMPLES[name]["evidence"]], SAMPLES[name]["rule_score"]


# --- factory ---------------------------------------------------------------

def test_factory_defaults_to_mock() -> None:
    client = create_llm_client(Settings(_env_file=None))
    assert isinstance(client, MockLLMClient)


def test_factory_builds_ollama_with_default_model() -> None:
    client = create_llm_client(Settings(_env_file=None, llm_provider="ollama"))
    assert isinstance(client, OllamaLLMClient) and client.model == "qwen3:8b"


def test_factory_requires_model_for_openai() -> None:
    with pytest.raises(LLMError, match="LLM_MODEL"):
        create_llm_client(Settings(_env_file=None, llm_provider="openai"))


# --- mock provider ---------------------------------------------------------

@pytest.mark.parametrize(("name", "verdict"), [("phishing", "phishing"), ("clean", "likely_legitimate"), ("sneaky", "phishing")])
def test_mock_verdicts(name: str, verdict: str) -> None:
    evidence, score = sample(name)
    assert run_judge(evidence, score, MockLLMClient()).verdict == verdict


def test_mock_only_uses_two_verdicts() -> None:
    warn_only = [EvidenceRow(id="E01", category="internal", check="x", result="warn", severity="medium",
                             confidence=0.5, summary="s", location="body")]
    report = run_judge(warn_only, 20, MockLLMClient())
    assert report.verdict == "likely_legitimate" and report.confidence == "low"


def test_mock_is_deterministic() -> None:
    evidence, score = sample("phishing")
    assert run_judge(evidence, score, MockLLMClient()) == run_judge(evidence, score, MockLLMClient())


# --- ollama adapter (fake HTTP server) -------------------------------------

def ollama_with(handler) -> OllamaLLMClient:
    return OllamaLLMClient(model="qwen3:8b", http_client=httpx.Client(transport=httpx.MockTransport(handler)))


def test_ollama_sends_schema_and_returns_content() -> None:
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(json.loads(request.content))
        return httpx.Response(200, json={"message": {"role": "assistant", "content": '{"ok": true}'}})

    result = ollama_with(handler).generate_json("sys", "user", {"type": "object"})
    assert result.text == '{"ok": true}' and result.provider == "ollama"
    assert seen["format"] == {"type": "object"}
    assert seen["stream"] is False and seen["think"] is False
    assert seen["options"]["temperature"] == 0


def test_ollama_missing_model_gives_pull_hint() -> None:
    client = ollama_with(lambda r: httpx.Response(404, json={"error": "model not found"}))
    with pytest.raises(LLMError, match="ollama pull qwen3:8b"):
        client.generate_json("s", "u", {})


def test_ollama_unreachable_gives_clear_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    with pytest.raises(LLMError, match="Could not reach Ollama"):
        ollama_with(handler).generate_json("s", "u", {})


# --- optional live test against your local Ollama --------------------------

@pytest.mark.skipif(os.environ.get("RUN_OLLAMA_TESTS") != "1", reason="set RUN_OLLAMA_TESTS=1 to call local Ollama")
def test_live_ollama_judges_phishing_sample() -> None:
    client = create_llm_client(Settings(_env_file=None, llm_provider="ollama"))
    evidence, score = sample("phishing")
    report = run_judge(evidence, score, client)
    assert report.verdict == "phishing"
    assert report.reasons
