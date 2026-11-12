"""Helpers shared by the tests: fixture loading, an .eml builder, and fake LLM clients."""

import json
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from app.detectors import DetectorContext, Finding, run_detectors
from app.judge.client import LLMClient, LLMError, LLMResult
from app.parsing import ParsedEmail, parse_email

FIXTURES = Path(__file__).parent / "fixtures"


def load_fixture(name: str) -> bytes:
    """Bytes of a file in tests/fixtures/."""
    return (FIXTURES / name).read_bytes()


def build_eml(
    *,
    from_: str = "Alice Example <alice@example.com>",
    subject: str = "Lunch on Friday",
    text: str = "Hi Bob, are we still on for lunch on Friday? Alice",
    html: str | None = None,
    reply_to: str | None = None,
    return_path: str | None = None,
    auth: list[str] | None = None,
    attachments: list[tuple[str, bytes, str]] | None = None,
) -> bytes:
    """Build a small, valid .eml in memory. Defaults describe a harmless personal email.

    ``attachments`` items are (filename, content, "maintype/subtype").
    ``auth`` items become Authentication-Results headers, top-most first.
    """
    msg = EmailMessage()
    if return_path:
        msg["Return-Path"] = return_path
    for header in auth or []:
        msg["Authentication-Results"] = header  # assigning again ADDS another header
    msg["From"] = from_
    msg["To"] = "Bob <bob@example.org>"
    msg["Subject"] = subject
    if reply_to:
        msg["Reply-To"] = reply_to
    msg.set_content(text)
    if html is not None:
        msg.add_alternative(html, subtype="html")
    for filename, content, mime in attachments or []:
        maintype, subtype = mime.split("/")
        msg.add_attachment(content, maintype=maintype, subtype=subtype, filename=filename)
    return msg.as_bytes()


def parse_built(**kwargs: Any) -> ParsedEmail:
    """build_eml(...) and parse it."""
    return parse_email(build_eml(**kwargs))


def findings_for(email: ParsedEmail, check: str, ctx: DetectorContext | None = None) -> list[Finding]:
    """Run all detectors and keep the findings of one check."""
    return [f for f in run_detectors(email, ctx) if f.check == check]


def nested_multipart(depth: int, innermost_text: str = "deep secret text") -> bytes:
    """An email with ``depth`` multiparts nested inside each other."""
    head = b"From: a@example.com\r\nSubject: deep\r\nMIME-Version: 1.0\r\n"
    body = b""
    for level in range(depth):
        body += b'Content-Type: multipart/mixed; boundary="b%d"\r\n\r\n--b%d\r\n' % (level, level)
    body += b"Content-Type: text/plain\r\n\r\n" + innermost_text.encode() + b"\r\n"
    for level in reversed(range(depth)):
        body += b"--b%d--\r\n" % level
    return head + body


def judge_answer(verdict: str = "phishing", evidence_ids: list[str] | None = None) -> str:
    """A valid JudgeOutput JSON string."""
    return json.dumps({
        "verdict": verdict,
        "confidence": "high",
        "summary": "Scripted summary.",
        "reasons": [{"text": "Scripted reason.", "evidence_ids": evidence_ids or ["E01"]}],
        "recommended_action": "Scripted action.",
    })


class ScriptedLLM(LLMClient):
    """Fake LLM: always gives the same answer, and records every prompt it received."""

    provider = "scripted"
    model = "scripted-v1"

    def __init__(self, answer: str) -> None:
        self.answer = answer
        self.prompts: list[tuple[str, str]] = []

    def generate_json(self, system_prompt: str, user_prompt: str, schema: dict[str, Any]) -> LLMResult:
        self.prompts.append((system_prompt, user_prompt))
        return LLMResult(text=self.answer, provider=self.provider, model=self.model, latency_ms=1)


class SequenceLLM(LLMClient):
    """Fake LLM that returns the given answers in order, and records every prompt."""

    provider = "sequence"
    model = "sequence-v1"

    def __init__(self, answers: list[str]) -> None:
        self.answers = list(answers)
        self.prompts: list[tuple[str, str]] = []

    def generate_json(self, system_prompt: str, user_prompt: str, schema: dict[str, Any]) -> LLMResult:
        self.prompts.append((system_prompt, user_prompt))
        return LLMResult(text=self.answers.pop(0), provider=self.provider, model=self.model, latency_ms=1)


def written_answer(summary: str, reason: str = "A clear reason.", action: str = "Delete the email.",
                   verdict: str = "phishing") -> str:
    """A valid JudgeOutput JSON string with the given reader-facing text."""
    return json.dumps({"verdict": verdict, "confidence": "high", "summary": summary,
                       "reasons": [{"text": reason, "evidence_ids": ["E01"]}], "recommended_action": action})


class GullibleLLM(ScriptedLLM):
    """Fake LLM that 'falls for' a prompt injection: always answers likely_legitimate."""

    def __init__(self) -> None:
        super().__init__(judge_answer("likely_legitimate", ["E01"]))


class UnreachableLLM(LLMClient):
    """Fake LLM whose server is down."""

    provider = "unreachable"
    model = "none"

    def generate_json(self, system_prompt: str, user_prompt: str, schema: dict[str, Any]) -> LLMResult:
        raise LLMError("Could not reach the provider.")
