"""Deterministic, offline "LLM" used by default and in tests.

Where this sits in the pipeline: an LLMClient adapter like the others, but it
never touches the network. It reads the evidence table out of the user prompt
and applies simple fixed rules, so the same input always gives the same report.
That makes the whole pipeline testable without a GPU or an API key.
"""

import json
import re
import time
from typing import Any

from app.judge.client import LLMClient, LLMError, LLMResult
from app.judge.plain_language import meaning

_EVIDENCE_BLOCK = re.compile(r"<evidence_table>\s*(.*?)\s*</evidence_table>", re.DOTALL)
_PHISHING_EXPLAINED = "(a phishing email: one that tries to trick you into giving away passwords, money or personal details)"


class MockLLMClient(LLMClient):
    """Rule-based stand-in for a real model.

    Like a real judge, it may only answer "phishing" or "likely_legitimate".
    Rules: any critical failure, or two or more high failures -> phishing (high).
    Any other failure of medium severity or above -> phishing (medium).
    Only warnings or low-severity failures -> likely_legitimate (low).
    Nothing flagged -> likely_legitimate (medium).
    """

    provider = "mock"

    def __init__(self, model: str = "mock-v1") -> None:
        self.model = model

    def generate_json(self, system_prompt: str, user_prompt: str, schema: dict[str, Any]) -> LLMResult:
        """Return a JSON report computed from the evidence in ``user_prompt``."""
        start = time.perf_counter()
        match = _EVIDENCE_BLOCK.search(user_prompt)
        if not match:
            raise LLMError("Mock provider: no <evidence_table> block in the prompt.")
        rows: list[dict[str, Any]] = json.loads(match.group(1))["evidence"]

        failed = [r for r in rows if r["result"] == "fail"]
        warned = [r for r in rows if r["result"] == "warn"]
        critical = [r for r in failed if r["severity"] == "critical"]
        high = [r for r in failed if r["severity"] == "high"]

        serious = [r for r in failed if r["severity"] != "low"]
        signs = len(failed) + len(warned)
        phishing_action = ("Do not click the links, open attachments, or reply. Delete the email. If it claims to "
                           "come from a company you use, contact that company using a website or phone number "
                           "you already know.")

        # Everything below is written for a reader with no technical background.
        if critical or len(high) >= 2:
            verdict, confidence, action = "phishing", "high", phishing_action
            summary = f"This email is very likely a scam {_PHISHING_EXPLAINED}. We found {signs} warning signs."
        elif serious:
            verdict, confidence, action = "phishing", "medium", phishing_action
            summary = f"This email is probably a scam {_PHISHING_EXPLAINED}. We found {signs} warning sign(s)."
        elif failed or warned:
            verdict, confidence = "likely_legitimate", "low"
            summary = f"We found no serious warning signs, only {signs} small point(s) worth a second look."
            action = ("It is probably fine. If it asks you to do something unusual, check with the sender "
                      "in another way first, for example by phone.")
        else:
            verdict, confidence = "likely_legitimate", "medium"
            summary = "We found no warning signs in this email."
            action = "No action needed, but stay alert for unexpected requests."

        flagged = (critical + high + [r for r in failed if r not in critical + high] + warned)[:5]
        if flagged:
            texts = [(meaning(r["check"]).if_problem, r["id"]) for r in flagged]
        else:
            texts = [(f"We checked {meaning(r['check']).looks_at}, and found nothing wrong.", r["id"])
                     for r in rows if r["result"] == "pass"][:3]
        # One reason per distinct sentence (two rows of the same check share their sentence).
        merged: dict[str, list[str]] = {}
        for text, evidence_id in texts:
            merged.setdefault(text, []).append(evidence_id)
        reasons = [{"text": text, "evidence_ids": ids} for text, ids in merged.items()]

        output = {
            "verdict": verdict,
            "confidence": confidence,
            "summary": summary,
            "reasons": reasons,
            "recommended_action": action,
        }
        latency_ms = int((time.perf_counter() - start) * 1000)
        return LLMResult(text=json.dumps(output), provider=self.provider, model=self.model, latency_ms=latency_ms)
