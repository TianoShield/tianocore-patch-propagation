"""TextAnalyzer: fast exact-ish baseline on comment/whitespace-normalized text."""

from __future__ import annotations

import hashlib
import re

from tianoshield_propagate.models import (
    ALREADY_PATCHED,
    NOT_APPLICABLE,
    UNCERTAIN,
    VULNERABLE,
    AnalyzerResult,
)


def strip_comments_and_ws(src: str) -> str:
    """Strip /* ... */ and // ... comments; collapse whitespace; ignore line endings."""
    # Remove /* ... */ (non-greedy across newlines)
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    # Remove // ... to end of line
    src = re.sub(r"//[^\n]*", "", src)
    # Normalize whitespace
    src = re.sub(r"\s+", " ", src).strip()
    return src


def text_hash(src: str) -> str:
    return hashlib.sha256(strip_comments_and_ws(src).encode("utf-8")).hexdigest()[:16]


def function_present(src: str, function: str) -> bool:
    # Quick check: does the function name appear as a definition?
    # Look for "<name> (" with a following "{" within ~800 chars.
    for m in re.finditer(rf"\b{re.escape(function)}\s*\(", src):
        tail = src[m.end(): m.end() + 800]
        if "{" in tail and not tail.lstrip().startswith(";"):
            return True
    return False


class TextAnalyzer:
    name = "text"

    def __init__(self, pre_src: str, post_src: str, function: str):
        self.function = function
        self.pre_hash = text_hash(pre_src)
        self.post_hash = text_hash(post_src)

    def analyze(self, vendor_src: str) -> AnalyzerResult:
        present = function_present(vendor_src, self.function)
        h = text_hash(vendor_src)
        diagnostics: dict[str, object] = {
            "function_present": present,
            "vendor_hash": h,
            "pre_hash": self.pre_hash,
            "post_hash": self.post_hash,
        }
        if not present:
            diagnostics["reason_code"] = "FUNCTION_ABSENT_IN_PREPARED_FILE"
            return AnalyzerResult(
                self.name, NOT_APPLICABLE, "high",
                [f"function `{self.function}` not present in the prepared target file"],
                diagnostics,
            )
        if h == self.pre_hash:
            diagnostics["reason_code"] = "NORMALIZED_TEXT_MATCHES_PRE_PATCH"
            return AnalyzerResult(
                self.name, VULNERABLE, "high",
                ["text-normalized match to upstream pre-patch"], diagnostics,
            )
        if h == self.post_hash:
            diagnostics["reason_code"] = "NORMALIZED_TEXT_MATCHES_POST_PATCH"
            return AnalyzerResult(
                self.name, ALREADY_PATCHED, "high",
                ["text-normalized match to upstream post-patch"], diagnostics,
            )
        diagnostics["reason_code"] = "NO_NORMALIZED_TEXT_MATCH"
        return AnalyzerResult(
            self.name, UNCERTAIN, "low",
            ["no text-level match; defer to AST analyzer"], diagnostics,
        )
