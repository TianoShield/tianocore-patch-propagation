"""TreeSitterAnalyzer: identifier-insensitive AST matching.

Assertions cover verdict/confidence/evidence/diagnostics shape only — never
exact hash values, which depend on the pinned tree-sitter grammar version.
"""

from __future__ import annotations

from tianoshield_propagate.analyzers.treesitter import TreeSitterAnalyzer, ast_hash, find_function_node, parse_c

PRE = """
int check(int count, char *buf) {
  int i;
  for (i = 0; i < count; i++) {
    buf[i] = 0;
  }
  return count;
}
"""

POST = """
int check(int count, char *buf) {
  int i;
  if (count > 64) {
    return -1;
  }
  for (i = 0; i < count; i++) {
    buf[i] = 0;
  }
  return count;
}
"""

# PRE with parameters and locals renamed — structurally identical.
RENAMED_PRE = """
int check(int n, char *data) {
  int idx;
  for (idx = 0; idx < n; idx++) {
    data[idx] = 0;
  }
  return n;
}
"""

DIVERGENT = """
int check(int count, char *buf) {
  int i;
  for (i = 0; i < count; i++) {
    buf[i] = 1;
  }
  return count;
}
"""


def test_find_function_node():
    assert find_function_node(parse_c(PRE), "check") is not None
    assert find_function_node(parse_c(PRE), "missing") is None


def test_ast_hash_invariant_to_identifier_renames():
    assert ast_hash(PRE, "check") == ast_hash(RENAMED_PRE, "check")


def test_ast_hash_distinguishes_real_changes():
    assert ast_hash(PRE, "check") != ast_hash(POST, "check")
    assert ast_hash(PRE, "check") != ast_hash(DIVERGENT, "check")


def test_renamed_vendor_matches_pre():
    a = TreeSitterAnalyzer(PRE, POST, "check")
    r = a.analyze(RENAMED_PRE)
    assert (r.analyzer, r.verdict, r.confidence) == ("tree-sitter", "VULNERABLE", "high")
    assert any("AST-normalized match to upstream pre-patch" in e for e in r.evidence)


def test_post_match():
    a = TreeSitterAnalyzer(PRE, POST, "check")
    r = a.analyze(POST)
    assert (r.verdict, r.confidence) == ("ALREADY_PATCHED", "high")


def test_function_absent():
    a = TreeSitterAnalyzer(PRE, POST, "check")
    r = a.analyze("int other(void) { return 1; }")
    assert (r.verdict, r.confidence) == ("NOT_APPLICABLE", "high")
    assert r.diagnostics["function_found"] is False
    assert r.diagnostics["vendor_hash"] is None


def test_divergent_is_uncertain():
    a = TreeSitterAnalyzer(PRE, POST, "check")
    r = a.analyze(DIVERGENT)
    assert (r.verdict, r.confidence) == ("UNCERTAIN", "low")
    assert any("no AST-level match" in e for e in r.evidence)


def test_diagnostics_shape():
    a = TreeSitterAnalyzer(PRE, POST, "check")
    d = a.analyze(PRE).diagnostics
    assert set(d) == {
        "function_found", "vendor_hash", "pre_hash", "post_hash", "reason_code",
    }
    assert d["reason_code"] == "NORMALIZED_AST_MATCHES_PRE_PATCH"
    assert isinstance(d["function_found"], bool)
