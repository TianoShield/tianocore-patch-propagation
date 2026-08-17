"""VerdictClassifier: aggregate analyzer observations into one target verdict.

Conservative rules:

- NOT_APPLICABLE only when ALL analyzers agree the function/path is absent.
  If detectors disagree on presence and no analyzer produced a strong match,
  the result is UNCERTAIN, never NOT_APPLICABLE.
- VULNERABLE / ALREADY_PATCHED only on strong (high-confidence) evidence.
  Contradictory strong results are UNCERTAIN rather than being resolved by
  analyzer order.
- UNCERTAIN otherwise. UNCERTAIN is a first-class outcome meaning "manual
  review required" — never "closer to pre" or "closer to post".
"""

from __future__ import annotations

from dataclasses import dataclass, field

from tianoshield_propagate.models import (
    ALREADY_PATCHED,
    NOT_APPLICABLE,
    UNCERTAIN,
    VULNERABLE,
    AnalyzerResult,
)


@dataclass
class Classification:
    verdict: str
    confidence: str
    chosen_analyzer: str
    evidence: list[str] = field(default_factory=list)


def classify(results: list[AnalyzerResult]) -> Classification:
    if not results:
        return Classification(UNCERTAIN, "low", "none", ["no analyzer produced a result"])

    absent = [r for r in results if r.verdict == NOT_APPLICABLE]
    strong = [
        r for r in results
        if r.verdict in (VULNERABLE, ALREADY_PATCHED) and r.confidence == "high"
    ]

    strong_verdicts = {r.verdict for r in strong}
    if len(strong_verdicts) > 1:
        evidence = [
            "high-confidence analyzers conflict; manual review required "
            "(" + "; ".join(f"{r.analyzer}: {r.verdict}" for r in strong) + ")"
        ]
        for r in results:
            evidence.extend(r.evidence)
        return Classification(UNCERTAIN, "low", "classifier", evidence)

    if absent and len(absent) == len(results):
        evidence = [e for r in absent for e in r.evidence]
        return Classification(
            NOT_APPLICABLE, "high",
            "+".join(r.analyzer for r in absent),
            evidence,
        )

    if strong:
        winner = strong[0]
        return Classification(winner.verdict, winner.confidence, winner.analyzer, list(winner.evidence))

    if absent:
        absent_names = ", ".join(r.analyzer for r in absent)
        present_names = ", ".join(r.analyzer for r in results if r.verdict != NOT_APPLICABLE)
        evidence = [
            f"analyzers disagree on function presence (absent per: {absent_names}; present per: {present_names})"
        ]
        for r in results:
            evidence.extend(r.evidence)
        return Classification(UNCERTAIN, "low", "classifier", evidence)

    last = results[-1]
    return Classification(UNCERTAIN, "low", last.analyzer, list(last.evidence))
