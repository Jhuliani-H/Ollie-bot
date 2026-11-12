"""Run the real pipeline on example .eml files and score the verdicts against their labels.

Where this sits: a developer tool, not part of the app. It runs exactly what
the API runs for an upload (app/pipeline.py: parse -> detectors -> evidence ->
judge), without the web server or database, and prints a scoreboard.

Labels come from the folder name: "phish" in the folder name means phishing,
"valid" or "ham" means legitimate. Safety: no URL in any email is fetched.

Usage (from the project folder, with the venv active):
    python scripts/try_eml.py                          # 3 phishing + 2 valid, random pick (seed 42)
    python scripts/try_eml.py --all --provider mock    # every example, fast offline run
    python scripts/try_eml.py --phishing 5 --valid 5 --seed 7
    python scripts/try_eml.py examples/raw_datasets/raw_phishing_mail/18_raw_phishing_sample-1039.eml
"""

import argparse
import logging
import random
import sys
import time
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))  # so "import app" works when run as a plain script

from app.config import Settings  # noqa: E402
from app.detectors import DetectorContext  # noqa: E402
from app.judge import LLMError, create_llm_client  # noqa: E402
from app.models import EvidenceRow, Report  # noqa: E402
from app.pipeline import AnalysisFailed, analyze_email  # noqa: E402

EXAMPLES_DIR = PROJECT_ROOT / "examples" / "raw_datasets"


def label_for(path: Path) -> str:
    """Ground-truth label from the email's own folder name, else its file name (tests/fixtures/phish_*.eml)."""
    for name in (path.resolve().parent.name.lower(), path.name.lower()):
        if "phish" in name:
            return "phishing"
        if "valid" in name or "ham" in name or name.startswith("clean"):
            return "valid"
    return "unknown"


def pick_files(n_phishing: int, n_valid: int, seed: int) -> list[Path]:
    """Random but repeatable pick; valid picks alternate between the easy and hard ham folders."""
    rng = random.Random(seed)
    folders = sorted(d for d in EXAMPLES_DIR.iterdir() if d.is_dir())
    phishing = sorted(f for d in folders if "phish" in d.name for f in d.glob("*.eml"))
    picked = rng.sample(phishing, min(n_phishing, len(phishing)))
    pools = [rng.sample(sorted(d.glob("*.eml")), len(list(d.glob("*.eml")))) for d in folders if "valid" in d.name]
    while len(picked) < n_phishing + n_valid and any(pools):
        for pool in pools:
            if pool and len(picked) < n_phishing + n_valid:
                picked.append(pool.pop())
    return picked


@dataclass
class Outcome:
    """One row of the scoreboard."""

    name: str
    label: str
    verdict: str
    confidence: str
    score: int
    seconds: float

    @property
    def correct(self) -> bool:
        """Phishing must be flagged (phishing or suspicious); valid mail must be likely_legitimate."""
        if self.label == "phishing":
            return self.verdict in ("phishing", "suspicious")
        return self.verdict == "likely_legitimate"


def print_report(evidence: list[EvidenceRow], score: int, report: Report, verbose: bool) -> None:
    """Print the non-passing evidence rows (all rows with --verbose) and the report.

    Excerpts are not printed: they are email content.
    """
    shown = [r for r in evidence if verbose or r.result in ("fail", "warn")]
    print(f"Evidence: {len(evidence)} rows, rule score {score}" + ("" if verbose else " (fail/warn rows only)"))
    for r in shown:
        flag = {"fail": "!!", "warn": " !"}.get(r.result, "  ")
        print(f" {flag} {r.id} {r.check:<21} {r.result:<11} {r.severity:<8} {r.summary}")
    print(f"\nVerdict: {report.verdict.upper()} (confidence: {report.confidence})")
    print(f"Summary: {report.summary}")
    for reason in report.reasons:
        print(f"  - {reason.text} [{', '.join(reason.evidence_ids)}]")
    print(f"Action:  {report.recommended_action}")


def main() -> int:
    """Pick emails, analyze them, print a scoreboard. Exit code 0 only if every verdict was right."""
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]  # emoji on Windows
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="*", type=Path, help="specific .eml files (default: random pick)")
    parser.add_argument("--all", action="store_true", help="run every example email")
    parser.add_argument("--phishing", type=int, default=3, help="phishing emails to pick (default 3)")
    parser.add_argument("--valid", type=int, default=2, help="valid emails to pick (default 2)")
    parser.add_argument("--seed", type=int, default=42, help="random seed, so the same files are picked again")
    parser.add_argument("--provider", choices=["mock", "ollama", "openai", "anthropic"])
    parser.add_argument("--model")
    parser.add_argument("--verbose", action="store_true", help="print every evidence row, not only fail/warn")
    parser.add_argument("--quiet", action="store_true", help="print only the scoreboard")
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")

    overrides: dict[str, str] = {k: v for k, v in {"llm_provider": args.provider, "llm_model": args.model}.items() if v}
    if args.provider and not args.model:
        overrides["llm_model"] = ""  # empty = that provider's default (don't reuse LLM_MODEL from .env)
    settings = Settings(**overrides)  # type: ignore[arg-type]
    try:
        client = create_llm_client(settings)
    except LLMError as exc:
        print(f"Setup error: {exc}", file=sys.stderr)
        return 2
    ctx = DetectorContext.from_settings(settings)

    if args.files:
        files = args.files
    elif args.all:
        files = sorted(EXAMPLES_DIR.rglob("*.eml"), key=lambda p: (p.parent.name, p.name))
    else:
        files = pick_files(args.phishing, args.valid, args.seed)
    print(f"Judge: {client.provider} / {client.model}   offline_mode={settings.offline_mode}   emails: {len(files)}")

    outcomes: list[Outcome] = []
    for index, path in enumerate(files, 1):
        label = label_for(path)
        if not args.quiet:
            print(f"\n{'=' * 100}\n[{index}/{len(files)}] {path.name}   (true label: {label})\n{'=' * 100}")
        start = time.perf_counter()
        try:
            result = analyze_email(path.read_bytes(), client, ctx)
        except AnalysisFailed as exc:
            print(f"{path.name}: FAILED ({exc.code})")
            outcomes.append(Outcome(path.name, label, f"error:{exc.code}", "-", 0, time.perf_counter() - start))
            continue
        outcome = Outcome(path.name, label, result.report.verdict, result.report.confidence, result.rule_score,
                          time.perf_counter() - start)
        outcomes.append(outcome)
        if not args.quiet:
            print_report(result.evidence, result.rule_score, result.report, args.verbose)
            print(f"-> {'CORRECT' if outcome.correct else 'WRONG'}  ({outcome.seconds:.1f}s)")

    print(f"\n{'=' * 100}\nSCOREBOARD\n{'=' * 100}")
    print(f"{'file':<40} {'label':<9} {'verdict':<18} {'conf':<7} {'rule':>4} {'time':>6}  result")
    for o in outcomes:
        print(f"{o.name[:40]:<40} {o.label:<9} {o.verdict:<18} {o.confidence:<7} {o.score:>4} {o.seconds:>5.1f}s"
              f"  {'ok' if o.correct else 'WRONG'}")
    phishing = [o for o in outcomes if o.label == "phishing"]
    valid = [o for o in outcomes if o.label == "valid"]
    print(f"\n{sum(o.correct for o in outcomes)}/{len(outcomes)} correct"
          f"   phishing caught: {sum(o.correct for o in phishing)}/{len(phishing)}"
          f"   valid passed: {sum(o.correct for o in valid)}/{len(valid)}")
    return 0 if all(o.correct for o in outcomes) else 1


if __name__ == "__main__":
    raise SystemExit(main())
