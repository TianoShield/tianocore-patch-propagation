"""TextAnalyzer: normalization, presence heuristic, verdict mapping."""

from __future__ import annotations

from tianoshield_propagate.analyzers.text import (
    TextAnalyzer,
    function_present,
    strip_comments_and_ws,
    text_hash,
)

PRE = """
int check(int a) {
  if (a > 0) {
    return a;
  }
  return 0;
}
"""

POST = """
int check(int a) {
  if (a > 0 && a < 10) {
    return a;
  }
  return 0;
}
"""


def test_strip_comments_and_whitespace():
    src = "int x; /* block\ncomment */ int y; // line comment\nint z;"
    assert strip_comments_and_ws(src) == "int x; int y; int z;"


def test_hash_invariant_to_comments_and_whitespace():
    variant = "int check(int a)\n{\n  /* guard */ if (a > 0) { return a; }\n  return 0;\n}"
    assert text_hash(variant) == text_hash(PRE)


def test_function_present_for_definition():
    assert function_present(PRE, "check")


def test_function_absent():
    assert not function_present(PRE, "missing")


def test_declaration_only_not_treated_as_definition():
    assert not function_present("int check(int a);\n", "check")


def test_analyze_verdicts():
    a = TextAnalyzer(PRE, POST, "check")

    r = a.analyze(PRE)
    assert (r.analyzer, r.verdict, r.confidence) == ("text", "VULNERABLE", "high")
    assert any("pre-patch" in e for e in r.evidence)

    r = a.analyze(POST)
    assert (r.verdict, r.confidence) == ("ALREADY_PATCHED", "high")

    r = a.analyze("int other(void) { return 1; }")
    assert (r.verdict, r.confidence) == ("NOT_APPLICABLE", "high")
    assert r.diagnostics["function_present"] is False

    r = a.analyze("int check(int a) { return a + 1; }")
    assert (r.verdict, r.confidence) == ("UNCERTAIN", "low")
    assert r.diagnostics["function_present"] is True


def test_diagnostics_shape():
    a = TextAnalyzer(PRE, POST, "check")
    d = a.analyze(PRE).diagnostics
    assert set(d) == {
        "function_present", "vendor_hash", "pre_hash", "post_hash", "reason_code",
    }
    assert d["reason_code"] == "NORMALIZED_TEXT_MATCHES_PRE_PATCH"
    assert isinstance(d["function_present"], bool)
    assert all(isinstance(d[k], str) for k in ("vendor_hash", "pre_hash", "post_hash"))
