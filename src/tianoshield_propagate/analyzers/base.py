"""Analyzer interface.

Analyzers observe one prepared target source against the upstream pre/post
pair and return an AnalyzerResult. They never decide the final target verdict;
that is the VerdictClassifier's job. A future SemanticAnalyzer (see
docs/SEMANTIC_ESCALATION.md) must satisfy this same interface.
"""

from __future__ import annotations

from typing import Protocol

from tianoshield_propagate.models import AnalyzerResult

__all__ = ["Analyzer", "AnalyzerResult"]


class Analyzer(Protocol):
    name: str

    def analyze(self, vendor_src: str) -> AnalyzerResult: ...
