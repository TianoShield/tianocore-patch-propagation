"""VerdictClassifier: conservative aggregation rules."""

from __future__ import annotations

from tianoshield_propagate.classifier import classify
from tianoshield_propagate.models import AnalyzerResult


def _r(analyzer, verdict, confidence, evidence=None):
    return AnalyzerResult(analyzer, verdict, confidence, evidence or [f"{analyzer} says {verdict}"])


def test_not_applicable_requires_all_analyzers_to_agree():
    c = classify([
        _r("text", "NOT_APPLICABLE", "high"),
        _r("tree-sitter", "NOT_APPLICABLE", "high"),
    ])
    assert (c.verdict, c.confidence) == ("NOT_APPLICABLE", "high")
    assert c.chosen_analyzer == "text+tree-sitter"


def test_strong_ast_match_wins_over_text_uncertain():
    c = classify([
        _r("text", "UNCERTAIN", "low"),
        _r("tree-sitter", "VULNERABLE", "high"),
    ])
    assert (c.verdict, c.chosen_analyzer) == ("VULNERABLE", "tree-sitter")


def test_text_match_takes_priority_in_analyzer_order():
    c = classify([
        _r("text", "VULNERABLE", "high"),
        _r("tree-sitter", "VULNERABLE", "high"),
    ])
    assert c.chosen_analyzer == "text"


def test_conflicting_strong_matches_are_uncertain():
    c = classify([
        _r("text", "VULNERABLE", "high"),
        _r("tree-sitter", "ALREADY_PATCHED", "high"),
    ])
    assert (c.verdict, c.confidence, c.chosen_analyzer) == (
        "UNCERTAIN", "low", "classifier",
    )
    assert any("conflict" in e for e in c.evidence)


def test_strong_match_beats_single_absence_claim():
    # One detector misses the function but the other finds and matches it:
    # presence is proven by the match.
    c = classify([
        _r("text", "NOT_APPLICABLE", "high"),
        _r("tree-sitter", "ALREADY_PATCHED", "high"),
    ])
    assert (c.verdict, c.chosen_analyzer) == ("ALREADY_PATCHED", "tree-sitter")


def test_presence_disagreement_without_match_is_uncertain():
    c = classify([
        _r("text", "NOT_APPLICABLE", "high"),
        _r("tree-sitter", "UNCERTAIN", "low"),
    ])
    assert (c.verdict, c.confidence) == ("UNCERTAIN", "low")
    assert any("disagree on function presence" in e for e in c.evidence)


def test_all_uncertain_stays_uncertain():
    c = classify([
        _r("text", "UNCERTAIN", "low"),
        _r("tree-sitter", "UNCERTAIN", "low"),
    ])
    assert (c.verdict, c.confidence) == ("UNCERTAIN", "low")


def test_weak_match_is_not_enough():
    # No "closer to pre/post" classification without strong evidence.
    c = classify([_r("text", "VULNERABLE", "medium")])
    assert c.verdict == "UNCERTAIN"


def test_empty_results():
    assert classify([]).verdict == "UNCERTAIN"
