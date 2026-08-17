"""Schema and coverage validation for the human-review ledger.

The ledger transcribes committed review documents; these tests keep the
machine-readable coverage facts (20 primary reviews, 11 independent second
reviews) consistent with the source documents and with the reviewer claims in
``candidates.yaml``. A claim of independent review for a pair the 11-row
independent review did not cover fails here.
"""

from __future__ import annotations

from copy import deepcopy
import importlib.util
import json

import yaml

from conftest import REPO_ROOT


PROVENANCE_ROOT = (
    REPO_ROOT / "experiments/candidate-discovery/2026-07-downstream-candidates"
)
LEDGER_PATH = PROVENANCE_ROOT / "review-ledger.json"
CANDIDATES_PATH = PROVENANCE_ROOT / "candidates.yaml"
INDEPENDENT_REVIEW_DOC = PROVENANCE_ROOT / "INDEPENDENT_REVIEW.md"
TARGET_LINEAGE_PATH = PROVENANCE_ROOT / "target-lineage.json"
BUILDER_SCRIPT = REPO_ROOT / "scripts/build-review-ledger.py"

REVIEW_ROLES = {"primary-manual-semantic", "independent-second"}
PATCH_STATES = {"pre-patch", "patched-equivalent"}
REQUIRED_REVIEW_FIELDS = {
    "adjudication_status",
    "blinded",
    "candidate_id",
    "confidence",
    "cve",
    "evidence_lines",
    "information_not_visible",
    "information_visible",
    "manual_patch_state",
    "review_role",
    "review_timestamp_utc",
    "reviewer_id",
    "rubric_version",
    "target_id",
    "visibility_status",
    "visibility_evidence",
}
VISIBILITY_STATUSES = {"documented", "unknown"}
# Information that invalidates a blinded review if it was visible.
BLINDING_BREAKERS = {
    "automatic-relationship-labels",
    "normalized-text-and-ast-relationship",
    "classifier-verdicts",
    "expected-verdicts",
}


def _load_builder():
    spec = importlib.util.spec_from_file_location("build_review_ledger", BUILDER_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BUILDER = _load_builder()
LEDGER = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
CANDIDATES = yaml.safe_load(CANDIDATES_PATH.read_text(encoding="utf-8"))


def test_ledger_reviews_are_schema_valid():
    assert LEDGER["schema_version"] == "0.1"
    assert LEDGER["rubric"]["version"] == "security-markers-v1"
    for review in LEDGER["reviews"]:
        assert REQUIRED_REVIEW_FIELDS <= set(review), review.get("target_id")
        assert review["review_role"] in REVIEW_ROLES
        assert review["manual_patch_state"] in PATCH_STATES
        assert isinstance(review["blinded"], bool)
        assert review["evidence_lines"]
        assert review["confidence"] in {"high", "medium", "low"}


def test_no_review_marked_blinded_saw_relationship_or_verdict_information():
    for review in LEDGER["reviews"]:
        if review["blinded"]:
            visible = set(review["information_visible"])
            assert not (visible & BLINDING_BREAKERS), review["target_id"]


def test_hidden_information_claims_require_documented_visibility():
    """A review may only claim information was NOT visible when its
    visibility boundary is contemporaneously documented."""
    for review in LEDGER["reviews"]:
        assert review["visibility_status"] in VISIBILITY_STATUSES
        if review["visibility_status"] != "documented":
            assert review["information_not_visible"] == [], review["target_id"]
        assert review["visibility_evidence"].strip()


def test_review_sessions_record_identity_scope_status_and_artifact():
    sessions = {s["session_id"]: s for s in LEDGER["review_sessions"]}
    assert set(sessions) == {
        "codex-primary-target-review",
        "codex-independent-target-review",
        "codex-signoff-review",
        "claude-adjudication",
    }
    for session in sessions.values():
        assert session["identity"]
        assert session["scope"]
        assert session["completion_status"]
    # The completed independent target review has a produced artifact; the
    # abandoned sign-off session must record that it produced none.
    assert sessions["codex-independent-target-review"]["artifact"] == (
        "INDEPENDENT_REVIEW.md"
    )
    assert sessions["codex-independent-target-review"]["completion_status"] == (
        "completed"
    )
    abandoned = sessions["codex-signoff-review"]
    assert abandoned["artifact"] is None
    assert "abandoned" in abandoned["completion_status"]
    assert LEDGER["session_provenance_note"].strip()


def test_ledger_coverage_matches_source_documents():
    primary = [
        review
        for review in LEDGER["reviews"]
        if review["review_role"] == "primary-manual-semantic"
    ]
    independent = [
        review
        for review in LEDGER["reviews"]
        if review["review_role"] == "independent-second"
    ]
    assert len(primary) == LEDGER["coverage"]["primary_review_pairs"] == 20
    assert (
        len(independent)
        == LEDGER["coverage"]["independent_second_review_pairs"]
        == 11
    )
    # Primary review must cover exactly the audited targets.
    lineage = json.loads(TARGET_LINEAGE_PATH.read_text(encoding="utf-8"))["records"]
    assert {(r["cve"], r["target_id"]) for r in primary} == {
        (r["cve"], r["target_id"]) for r in lineage
    }
    # The independent population is the 11 rows of the committed document.
    doc_rows = [
        line
        for line in INDEPENDENT_REVIEW_DOC.read_text(encoding="utf-8").splitlines()
        if line.startswith("| ")
        and not line.startswith("| target_id")
        and not line.startswith("|---")
    ]
    assert len(doc_rows) == len(independent) == 11


def test_committed_ledger_matches_regeneration_from_source_documents():
    assert BUILDER.build_ledger() == LEDGER


def test_independent_reviews_agree_with_primary_labels():
    labels = {
        (review["cve"], review["target_id"], review["review_role"]):
            review["manual_patch_state"]
        for review in LEDGER["reviews"]
    }
    for (cve, target_id, role), label in labels.items():
        if role == "independent-second":
            assert labels[(cve, target_id, "primary-manual-semantic")] == label


def test_candidates_reviewer_claims_match_ledger_coverage():
    assert BUILDER.validate_coverage(LEDGER, CANDIDATES) == []


def test_overclaimed_independent_review_is_detected():
    """An 'all 20 independently reviewed' claim must fail against the ledger."""
    doctored = deepcopy(CANDIDATES)
    problems_found = 0
    for candidate in doctored["candidates"]:
        for lineage in candidate.get("target_lineage", {}).values():
            ground_truth = lineage.get("ground_truth")
            if ground_truth and ground_truth["reviewers"] == ["codex-primary"]:
                ground_truth["reviewers"] = ["codex-primary", "codex-independent"]
                problems_found += 1
    assert problems_found == 9
    problems = BUILDER.validate_coverage(LEDGER, doctored)
    assert len(problems) == 9
    assert all("does not contain" in problem for problem in problems)


def test_missing_recorded_reviewer_is_detected():
    doctored = deepcopy(CANDIDATES)
    for candidate in doctored["candidates"]:
        if candidate["id"] == "audk-master-divergent":
            ground_truth = candidate["target_lineage"]["CVE-2024-38797"][
                "ground_truth"
            ]
            ground_truth["reviewers"] = ["codex-primary"]
    problems = BUILDER.validate_coverage(LEDGER, doctored)
    assert problems == [
        "audk-master-divergent/CVE-2024-38797 has an independent second review "
        "in the ledger but does not record the reviewer"
    ]
