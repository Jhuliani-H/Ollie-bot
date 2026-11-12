"""Deterministic detectors: ParsedEmail in, evidence findings out (pipeline step 2).

internal/ looks at the email's content; external/ looks at the sender and
infrastructure. ``run_detectors`` runs them all.
"""

from app.detectors.base import DetectorContext, Finding, TxtResolver
from app.detectors.runner import DETECTORS, run_detectors

__all__ = ["DetectorContext", "Finding", "TxtResolver", "DETECTORS", "run_detectors"]
