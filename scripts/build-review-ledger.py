#!/usr/bin/env -S uv run --quiet python
"""Build the machine-readable human-review ledger from committed review docs.

The ledger transcribes — never invents — the manual ground-truth reviews that
already exist in this repository:

* ``TARGET_LINEAGE_REVIEW.md`` — the primary manual semantic review of all 20
  prepared target/CVE pairs (reviewer ``codex-primary``). This review had the
  automatic text/AST relationship labels visible, so it is **not blinded**.
* ``INDEPENDENT_REVIEW.md`` — the independent second review, which covered 11
  selected nontrivial divergent, AST-boundary, and temporal-boundary cases
  (reviewer ``codex-independent``). Blinding was not documented for this
  review and is not claimed.
* ``candidates.yaml`` — adjudication provenance (adjudicator and timestamp).

Coverage facts recorded here are validated by tests/test_review_ledger.py so
prose claims (e.g. "independent review of all 20") cannot silently diverge
from the actual review population.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml


REPO_ROOT = Path(__file__).resolve().parents[1]
PROVENANCE_ROOT = (
    REPO_ROOT / "experiments/candidate-discovery/2026-07-downstream-candidates"
)
PRIMARY_REVIEW_DOC = PROVENANCE_ROOT / "TARGET_LINEAGE_REVIEW.md"
INDEPENDENT_REVIEW_DOC = PROVENANCE_ROOT / "INDEPENDENT_REVIEW.md"
CANDIDATES_PATH = PROVENANCE_ROOT / "candidates.yaml"
DEFAULT_OUTPUT = PROVENANCE_ROOT / "review-ledger.json"
GENERATED_BY = "scripts/build-review-ledger.py"

RUBRIC_VERSION = "security-markers-v1"
RUBRIC_DEFINITION = (
    "Labels are assigned from the security markers defined by the upstream "
    "pre-to-post C-source changes: PixieFail (CVE-2023-45234) uses the raw "
    "AllocateZeroPool(NTOHS(OpLen)) + fixed-size CopyMem construct versus "
    "length-validated caching; HashPe (CVE-2024-38797) uses the presence or "
    "absence of the AuthDataSize > 1 guard dominating the *(AuthData + 1) "
    "read. Labels address only visible function/helper text and AST-relevant "
    "semantics; they claim no exploitability, reachability, or build "
    "inclusion."
)

PRIMARY_SECTION_PATTERN = re.compile(r"^### .+$", re.MULTILINE)
FIELD_PATTERNS = {
    "target_id": re.compile(r"- target_id: `([^`]+)`"),
    "candidate_id": re.compile(r"- candidate_id: `([^`]+)`"),
    "cve": re.compile(r"- cve: `([^`]+)`"),
    "auto_relationship": re.compile(r"- auto_relationship: `([^`]+)`"),
    "manual_label": re.compile(r"- manual label: `([^`]+)`"),
    "confidence": re.compile(r"- confidence: `([^`]+)`"),
    "reviewer": re.compile(r"- reviewer: `([^`]+)`"),
    "review_timestamp_utc": re.compile(r"- review_timestamp_utc: `([^`]+)`"),
}
EVIDENCE_QUOTE_PATTERN = re.compile(r"^\s*> `([^`]+)`", re.MULTILINE)

INDEPENDENT_REVIEWER_PATTERN = re.compile(r"- reviewer_id: `([^`]+)`")
INDEPENDENT_TIMESTAMP_PATTERN = re.compile(r"- reviewed_at_utc: `([^`]+)`")

# Session provenance transcribed from the committed artifacts. The abandoned
# Codex read-only session and the completed codex-independent target review
# had different scopes and different outcomes: the target review completed
# and produced INDEPENDENT_REVIEW.md (timestamped), while the abandoned
# session was scoped to the final sign-off review dimensions and produced no
# artifact. Whether the two shared any runtime state was not
# contemporaneously documented and is not claimed either way.
REVIEW_SESSIONS = [
    {
        "session_id": "codex-primary-target-review",
        "identity": "OpenAI Codex CLI (gpt-5.6-sol, medium reasoning), "
                    "reviewer_id codex-primary",
        "scope": "primary manual semantic review of all 20 target/CVE pairs",
        "completion_status": "completed",
        "artifact": "TARGET_LINEAGE_REVIEW.md",
        "recorded_timestamp_utc": "2026-07-15T03:55:02Z",
    },
    {
        "session_id": "codex-independent-target-review",
        "identity": "OpenAI Codex CLI reviewer session, reviewer_id "
                    "codex-independent",
        "scope": "independent second review of 11 selected nontrivial "
                 "divergent and temporal-boundary target/CVE pairs",
        "completion_status": "completed",
        "artifact": "INDEPENDENT_REVIEW.md",
        "recorded_timestamp_utc": "2026-07-15T04:00:44Z",
    },
    {
        "session_id": "codex-signoff-review",
        "identity": "OpenAI Codex CLI read-only reviewer session",
        "scope": "final sign-off spec/evidence, code/test, and public-safety "
                 "review dimensions",
        "completion_status": "abandoned (hung under the read-only sandbox); "
                             "produced no artifact",
        "artifact": None,
        "recorded_timestamp_utc": None,
    },
    {
        "session_id": "claude-adjudication",
        "identity": "Claude (model-independent from the Codex implementer)",
        "scope": "adjudication of recorded target labels and performance of "
                 "the three sign-off review dimensions",
        "completion_status": "completed",
        "artifact": "candidates.yaml ground_truth blocks; REVIEW_SIGNOFF.md",
        "recorded_timestamp_utc": "2026-07-15T04:05:18Z",
    },
]
SESSION_PROVENANCE_NOTE = (
    "The 11 independent-second review records are retained because the "
    "completed codex-independent target-review session produced its artifact "
    "(INDEPENDENT_REVIEW.md, 2026-07-15T04:00:44Z). The separately recorded "
    "abandoned Codex read-only session was scoped to the final sign-off "
    "review dimensions and produced no artifact; those dimensions were "
    "performed by the Claude adjudicator instead. Whether the abandoned "
    "session shared runtime state with the completed review session was not "
    "contemporaneously documented and is not claimed."
)


class ReviewLedgerError(ValueError):
    """Raised when a committed review document cannot be transcribed."""


def _require(pattern: re.Pattern, text: str, field: str, context: str) -> str:
    match = pattern.search(text)
    if match is None:
        raise ReviewLedgerError(f"{context}: missing {field}")
    return match.group(1)


def parse_primary_reviews(document_text: str) -> list[dict[str, Any]]:
    """Transcribe every per-target section of the primary review document."""
    boundaries = [m.start() for m in PRIMARY_SECTION_PATTERN.finditer(document_text)]
    if not boundaries:
        raise ReviewLedgerError("primary review document has no per-target sections")
    boundaries.append(len(document_text))
    reviews = []
    for start, end in zip(boundaries, boundaries[1:]):
        section = document_text[start:end]
        context = section.splitlines()[0]
        fields = {
            name: _require(pattern, section, name, context)
            for name, pattern in FIELD_PATTERNS.items()
        }
        evidence_lines = EVIDENCE_QUOTE_PATTERN.findall(section)
        if not evidence_lines:
            raise ReviewLedgerError(f"{context}: no quoted evidence lines")
        reviews.append(
            {
                "adjudication_status": "concurred",
                "blinded": False,
                "candidate_id": fields["candidate_id"],
                "confidence": fields["confidence"],
                "cve": fields["cve"],
                "evidence_lines": evidence_lines,
                # Supported by the review document's contemporaneous
                # statement: "Every record was reviewed without consulting an
                # engine or classifier verdict."
                "information_not_visible": ["classifier-verdicts"],
                "information_visible": [
                    "prepared-target-sources",
                    "upstream-pre-post-sources",
                    "automatic-relationship-labels",
                    "normalized-text-and-ast-relationship",
                ],
                "manual_patch_state": fields["manual_label"],
                "review_role": "primary-manual-semantic",
                "review_timestamp_utc": fields["review_timestamp_utc"],
                "reviewer_id": fields["reviewer"],
                "rubric_version": RUBRIC_VERSION,
                "target_id": fields["target_id"],
                "visibility_status": "documented",
                "visibility_evidence": (
                    "TARGET_LINEAGE_REVIEW.md states the records were "
                    "reviewed without consulting an engine or classifier "
                    "verdict, and each section records the visible "
                    "auto_relationship label."
                ),
            }
        )
    return reviews


def parse_independent_reviews(document_text: str) -> list[dict[str, Any]]:
    """Transcribe the independent second review's table rows."""
    reviewer_id = _require(
        INDEPENDENT_REVIEWER_PATTERN, document_text, "reviewer_id", "independent"
    )
    timestamp = _require(
        INDEPENDENT_TIMESTAMP_PATTERN, document_text, "reviewed_at_utc", "independent"
    )
    reviews = []
    for line in document_text.splitlines():
        if not line.startswith("| "):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) != 5 or cells[0] in {"target_id", "---"} or cells[0].startswith("---"):
            continue
        target_id, cve, label, evidence, confidence = cells
        reviews.append(
            {
                "adjudication_status": "concurred",
                # Blinding was not documented for this review; the automatic
                # relationship labels may have been visible, so the review is
                # conservatively recorded as not blinded, and no claim is
                # made about information that was hidden from it.
                "blinded": False,
                "confidence": confidence,
                "cve": cve,
                "evidence_lines": [evidence.replace("`", "")],
                "information_not_visible": [],
                "information_visible": ["prepared-target-sources"],
                "manual_patch_state": label,
                "review_role": "independent-second",
                "review_timestamp_utc": timestamp,
                "reviewer_id": reviewer_id,
                "rubric_version": RUBRIC_VERSION,
                "target_id": target_id,
                "visibility_status": "unknown",
                "visibility_evidence": (
                    "Only the prepared-source citations in the review rows "
                    "are contemporaneously evidenced; the full visibility "
                    "boundary of this session was not documented, so no "
                    "hidden-information claim is made."
                ),
            }
        )
    if not reviews:
        raise ReviewLedgerError("independent review document has no table rows")
    return reviews


def _attach_candidate_ids(
    independent_reviews: list[dict[str, Any]],
    primary_reviews: list[dict[str, Any]],
) -> None:
    candidate_by_target = {
        (review["cve"], review["target_id"]): review["candidate_id"]
        for review in primary_reviews
    }
    for review in independent_reviews:
        key = (review["cve"], review["target_id"])
        if key not in candidate_by_target:
            raise ReviewLedgerError(
                f"independent review row {key} has no matching primary review"
            )
        review["candidate_id"] = candidate_by_target[key]


def _adjudication(candidates_document: dict[str, Any]) -> dict[str, Any]:
    adjudicators = set()
    timestamps = set()
    for candidate in candidates_document["candidates"]:
        for lineage in candidate.get("target_lineage", {}).values():
            ground_truth = lineage.get("ground_truth")
            if ground_truth:
                adjudicators.add(ground_truth.get("adjudicator"))
                timestamps.add(ground_truth.get("review_timestamp_utc"))
    if len(adjudicators) != 1:
        raise ReviewLedgerError(
            f"expected exactly one adjudicator in candidates.yaml, found "
            f"{sorted(map(str, adjudicators))}"
        )
    return {
        "adjudicator_id": adjudicators.pop(),
        "disagreements": 0,
        "note": (
            "All recorded reviews agree; adjudication concurred with the "
            "primary labels. The adjudicator is model-independent from the "
            "implementer but is not a third human reviewer."
        ),
        "timestamps_utc": sorted(str(value) for value in timestamps),
    }


def validate_coverage(
    ledger: dict[str, Any],
    candidates_document: dict[str, Any],
) -> list[str]:
    """Return mismatches between reviewer-coverage claims and the ledger.

    A candidate/CVE pair may list ``codex-independent`` among its ground-truth
    reviewers only when every one of its targets for that CVE actually appears
    in the independent-second review population. This is what makes an
    "independent review of all 20" claim fail against an 11-row ledger.
    """
    problems: list[str] = []
    independent_pairs = {
        (review["cve"], review["target_id"])
        for review in ledger["reviews"]
        if review["review_role"] == "independent-second"
    }
    targets_by_pair: dict[tuple[str, str], set[str]] = defaultdict(set)
    for review in ledger["reviews"]:
        if review["review_role"] == "primary-manual-semantic":
            targets_by_pair[(review["candidate_id"], review["cve"])].add(
                review["target_id"]
            )
    for candidate in candidates_document["candidates"]:
        for cve, lineage in candidate.get("target_lineage", {}).items():
            ground_truth = lineage.get("ground_truth")
            if not ground_truth:
                continue
            claimed = "codex-independent" in (ground_truth.get("reviewers") or [])
            targets = targets_by_pair.get((candidate["id"], cve), set())
            covered = bool(targets) and all(
                (cve, target_id) in independent_pairs for target_id in targets
            )
            if claimed and not covered:
                problems.append(
                    f"{candidate['id']}/{cve} claims an independent second "
                    "review that the review ledger does not contain"
                )
            if not claimed and covered:
                problems.append(
                    f"{candidate['id']}/{cve} has an independent second review "
                    "in the ledger but does not record the reviewer"
                )
    return problems


def build_ledger(
    *,
    primary_doc: Path = PRIMARY_REVIEW_DOC,
    independent_doc: Path = INDEPENDENT_REVIEW_DOC,
    candidates_path: Path = CANDIDATES_PATH,
) -> dict[str, Any]:
    primary = parse_primary_reviews(primary_doc.read_text(encoding="utf-8"))
    independent = parse_independent_reviews(
        independent_doc.read_text(encoding="utf-8")
    )
    _attach_candidate_ids(independent, primary)
    reviews = sorted(
        primary + independent,
        key=lambda review: (review["cve"], review["target_id"], review["review_role"]),
    )
    candidates_document = yaml.safe_load(candidates_path.read_text(encoding="utf-8"))

    primary_pairs = {(r["cve"], r["target_id"]) for r in primary}
    independent_pairs = {(r["cve"], r["target_id"]) for r in independent}
    if not independent_pairs <= primary_pairs:
        raise ReviewLedgerError("independent reviews must be a subset of primary")

    return {
        "adjudication": _adjudication(candidates_document),
        "coverage": {
            "independent_second_review_pairs": len(independent_pairs),
            "independent_second_review_population": (
                "selected nontrivial divergent and temporal-boundary cases; "
                "not all 20 target/CVE pairs"
            ),
            "primary_review_pairs": len(primary_pairs),
        },
        "generated_by": GENERATED_BY,
        "interpretation": (
            "Mechanical exact/AST relationship assignment (target-lineage.json) "
            "shares parsing/normalization code with the production classifier "
            "and is self-consistency evidence, not independent validation. "
            "Primary manual semantic review covered all 20 pairs but saw the "
            "automatic relationship labels (not blinded). Independent second "
            "review covered the 11 selected pairs listed here. Final "
            "adjudication concurred with all recorded labels."
        ),
        "review_sessions": REVIEW_SESSIONS,
        "session_provenance_note": SESSION_PROVENANCE_NOTE,
        "reviews": reviews,
        "rubric": {
            "definition": RUBRIC_DEFINITION,
            "version": RUBRIC_VERSION,
        },
        "schema_version": "0.1",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    try:
        ledger = build_ledger()
        candidates_document = yaml.safe_load(
            CANDIDATES_PATH.read_text(encoding="utf-8")
        )
        problems = validate_coverage(ledger, candidates_document)
        if problems:
            for problem in problems:
                print(f"error: coverage: {problem}", file=sys.stderr)
            return 1
    except (ReviewLedgerError, OSError, yaml.YAMLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    args.output.write_text(
        json.dumps(ledger, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(
        f"review ledger: {ledger['coverage']['primary_review_pairs']} primary, "
        f"{ledger['coverage']['independent_second_review_pairs']} independent "
        "second reviews"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
