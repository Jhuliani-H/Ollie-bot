"""Run the judge on the sample evidence tables and print the reports.

Where this sits: a developer tool, not part of the app. It lets you try a
provider (for example local Ollama) before the API and detectors exist.

Usage (from the project folder, with the venv active):
    python scripts/try_judge.py                          # all samples, provider from .env / env vars
    python scripts/try_judge.py sneaky --provider ollama --model qwen3:8b
"""

import argparse
import json
import logging
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))  # so "import app" works when run as a plain script

from app.config import Settings  # noqa: E402
from app.judge import JudgeError, LLMError, create_llm_client, run_judge  # noqa: E402
from app.models import EvidenceRow  # noqa: E402

SAMPLES_PATH = Path(__file__).with_name("sample_evidence.json")


def main() -> int:
    """Parse arguments, run each requested sample, print its report. Returns an exit code."""
    samples = {k: v for k, v in json.loads(SAMPLES_PATH.read_text(encoding="utf-8")).items() if not k.startswith("_")}
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("samples", nargs="*", help=f"which samples to run: {', '.join(samples)} (default: all)")
    parser.add_argument("--provider", choices=["mock", "ollama", "openai", "anthropic"])
    parser.add_argument("--model")
    args = parser.parse_args()
    unknown = [name for name in args.samples if name not in samples]
    if unknown:
        parser.error(f"unknown sample(s): {', '.join(unknown)}")
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    overrides = {k: v for k, v in {"llm_provider": args.provider, "llm_model": args.model}.items() if v}
    if args.provider and not args.model:
        overrides["llm_model"] = ""  # empty = that provider's default (don't reuse LLM_MODEL from .env)
    settings = Settings(**overrides)
    try:
        client = create_llm_client(settings)
    except LLMError as exc:
        print(f"Setup error: {exc}", file=sys.stderr)
        return 2

    exit_code = 0
    for name in args.samples or list(samples):
        evidence = [EvidenceRow(**row) for row in samples[name]["evidence"]]
        print(f"\n=== {name} ({client.provider} / {client.model}) ===")
        start = time.perf_counter()
        try:
            report = run_judge(evidence, samples[name]["rule_score"], client)
        except (LLMError, JudgeError) as exc:
            print(f"FAILED: {exc}")
            exit_code = 1
            continue
        print(report.model_dump_json(indent=2))
        print(f"({time.perf_counter() - start:.1f}s)")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
