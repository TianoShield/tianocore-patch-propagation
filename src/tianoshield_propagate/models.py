"""Data model for analyzer results, target verdicts, and run reports.

The JSON serialization of RunReport (see report.py and
schema/report-v0.2.schema.json) is the tool's stable API.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

# Verdict labels
VULNERABLE = "VULNERABLE"
ALREADY_PATCHED = "ALREADY_PATCHED"
NOT_APPLICABLE = "NOT_APPLICABLE"
UNCERTAIN = "UNCERTAIN"

VERDICTS = (VULNERABLE, ALREADY_PATCHED, NOT_APPLICABLE, UNCERTAIN)


class PropagateError(Exception):
    """Base class for user-facing errors (CLI exit code 2)."""


@dataclass
class PatchInfo:
    """Patch/advisory metadata carried from the manifest into the report."""
    id: str
    function: str
    title: Optional[str] = None
    file: Optional[str] = None
    advisory_ids: list[str] = field(default_factory=list)
    upstream_pre_commit: Optional[str] = None
    upstream_post_commit: Optional[str] = None
    upstream_pr: Optional[str] = None


@dataclass
class AnalyzerResult:
    """One analyzer's observation for one target. All attempts are recorded
    in the report, not just the winning one."""
    analyzer: str
    verdict: str
    confidence: str  # high / medium / low
    evidence: list[str] = field(default_factory=list)
    diagnostics: dict[str, object] = field(default_factory=dict)


@dataclass
class TargetVerdict:
    """Final classification of one downstream target."""
    id: str
    verdict: str
    confidence: str
    chosen_analyzer: str
    evidence: list[str] = field(default_factory=list)
    analyzer_results: list[AnalyzerResult] = field(default_factory=list)
    repo: Optional[str] = None
    ref: Optional[str] = None
    source_path: Optional[str] = None   # repo-relative path of the original file
    local_path: Optional[str] = None    # manifest-relative; nulled in public-safe output
    semantic_case: Optional[str] = None         # fixture-only
    expected_verdict: Optional[str] = None      # fixture-only
    matches_expectation: Optional[bool] = None  # None when no expectation declared
    recommended_human_action: str = ""
    limitations: list[str] = field(default_factory=list)


@dataclass
class ReportInputs:
    """Provenance of the run's inputs. All fields nullable: public-safe
    output nulls local path information rather than omitting the keys."""
    manifest_path: Optional[str]
    upstream_pre: Optional[str]
    upstream_post: Optional[str]


@dataclass
class RunReport:
    run_id: str
    generated_at: str  # UTC ISO-8601, Z-suffixed
    patch: PatchInfo
    inputs: ReportInputs
    targets: list[TargetVerdict] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)
    schema_version: str = "0.2"
    mode: str = "advisory"
