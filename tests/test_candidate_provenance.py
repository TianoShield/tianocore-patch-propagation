"""Candidate provenance manifest loading and schema validation."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest
import yaml

from conftest import REPO_ROOT


CANDIDATE_DIR = (
    REPO_ROOT
    / "experiments/candidate-discovery/2026-07-downstream-candidates"
)
CANDIDATE_MANIFEST = CANDIDATE_DIR / "candidates.yaml"
SCHEMA_DOCUMENT = REPO_ROOT / "docs/CANDIDATE_PROVENANCE_SCHEMA.md"
CANDIDATE_README = CANDIDATE_DIR / "README.md"
COLLECTOR_SCRIPT = REPO_ROOT / "scripts/collect-downstream-candidate-evidence.py"

SHA_PATTERN = re.compile(r"[0-9a-f]{40}")
PATCHES = {
    "CVE-2023-45234": {
        "function": "PxeBcHandleDhcp6Offer",
        "source_path": "NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c",
        "upstream_post_commit": "1b53515d53d303166b2bbd31e2cc7f16fd0aecd7",
    },
    "CVE-2024-38797": {
        "function": "HashPeImageByType",
        "source_path": (
            "SecurityPkg/Library/DxeImageVerificationLib/"
            "DxeImageVerificationLib.c"
        ),
        "upstream_post_commit": "5f08635ee7c176f78f788aa6528b43f18536a80b",
    },
}
REPOSITORY_KINDS = {"fork-network", "standalone"}
LINEAGE_METHODS = {"github_compare", "upstream_commit_lookup"}
LINEAGE_STATUSES = {
    "pending-verification",
    "eligible",
    "rejected",
    "evidence-incomplete",
}
TARGET_RELATIONSHIPS = {
    "exact_pre",
    "exact_post",
    "ast_pre_equivalent",
    "ast_post_equivalent",
    "divergent_pre_patch",
    "divergent_patched",
    "function_absent",
    "unknown",
    "pending_review",
}
PATCH_ORIGINS = {
    "upstream_sha",
    "independent_cherry_pick",
    "manual_equivalent",
    "no_patch",
    "unknown",
}
INCLUSION_STATUSES = {"candidate", "core", "appendix", "rejected"}


def _load_collector_module():
    spec = importlib.util.spec_from_file_location(
        "collect_downstream_candidate_evidence",
        COLLECTOR_SCRIPT,
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load collector module from {COLLECTOR_SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


collector = _load_collector_module()


def _mapping(value, field: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{field} must be a mapping")
    return value


def _nonempty_string(mapping: dict, field: str, context: str) -> str:
    value = mapping.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{context}.{field} must be a non-empty string")
    return value


def _enum(mapping: dict, field: str, allowed: set[str], context: str) -> str:
    value = _nonempty_string(mapping, field, context)
    if value not in allowed:
        raise ValueError(f"invalid {context}.{field}: {value!r}")
    return value


def _full_sha(value: str, field: str) -> None:
    if SHA_PATTERN.fullmatch(value) is None:
        raise ValueError(f"{field} must be a full 40-character lowercase SHA")


def validate_candidate_provenance(document) -> dict:
    """Validate and return one candidate provenance document."""
    root = _mapping(document, "document")
    _nonempty_string(root, "schema_version", "document")

    upstream = _mapping(root.get("upstream"), "upstream")
    _nonempty_string(upstream, "repo", "upstream")
    _nonempty_string(upstream, "branch", "upstream")

    patches = _mapping(root.get("patches"), "patches")
    if set(patches) != set(PATCHES):
        raise ValueError("patches must contain exactly the two approved CVE ids")
    for cve_id, expected in PATCHES.items():
        patch = _mapping(patches[cve_id], f"patches.{cve_id}")
        for field, expected_value in expected.items():
            value = _nonempty_string(patch, field, f"patches.{cve_id}")
            if value != expected_value:
                raise ValueError(
                    f"patches.{cve_id}.{field} must be {expected_value!r}"
                )
        _full_sha(
            patch["upstream_post_commit"],
            f"patches.{cve_id}.upstream_post_commit",
        )

    candidates = root.get("candidates")
    if not isinstance(candidates, list):
        raise ValueError("candidates must be a list")
    seen_candidate_ids: set[str] = set()
    for index, raw_candidate in enumerate(candidates):
        context = f"candidates[{index}]"
        candidate = _mapping(raw_candidate, context)
        for field in ("id", "repo", "repo_slug", "requested_ref"):
            _nonempty_string(candidate, field, context)
        candidate_id = candidate["id"]
        if candidate_id in seen_candidate_ids:
            raise ValueError(f"duplicate candidate id {candidate_id!r}")
        seen_candidate_ids.add(candidate_id)
        resolved_sha = _nonempty_string(candidate, "resolved_sha", context)
        _full_sha(resolved_sha, f"{context}.resolved_sha")

        repository_kind = _enum(
            candidate, "repository_kind", REPOSITORY_KINDS, context
        )
        functions = candidate.get("functions")
        if (
            not isinstance(functions, list)
            or not functions
            or any(function_id not in PATCHES for function_id in functions)
            or len(functions) != len(set(functions))
        ):
            raise ValueError(
                f"{context}.functions must be a non-empty subset of approved CVE ids"
            )

        repository_lineage = _mapping(
            candidate.get("repository_lineage"),
            f"{context}.repository_lineage",
        )
        method = _enum(
            repository_lineage,
            "method",
            LINEAGE_METHODS,
            f"{context}.repository_lineage",
        )
        expected_method = {
            "fork-network": "github_compare",
            "standalone": "upstream_commit_lookup",
        }[repository_kind]
        if method != expected_method:
            raise ValueError(
                f"{context}.repository_lineage.method must be {expected_method!r}"
            )
        _enum(
            repository_lineage,
            "status",
            LINEAGE_STATUSES,
            f"{context}.repository_lineage",
        )

        target_lineage = _mapping(
            candidate.get("target_lineage"), f"{context}.target_lineage"
        )
        missing_functions = set(functions) - set(target_lineage)
        if missing_functions:
            raise ValueError(
                f"{context}.target_lineage is missing {sorted(missing_functions)!r}"
            )
        unsupported_functions = set(target_lineage) - set(PATCHES)
        if unsupported_functions:
            raise ValueError(
                f"{context}.target_lineage has unsupported CVE ids "
                f"{sorted(unsupported_functions)!r}"
            )
        relationships = []
        for cve_id, raw_lineage in target_lineage.items():
            lineage_context = f"{context}.target_lineage.{cve_id}"
            lineage = _mapping(raw_lineage, lineage_context)
            relationships.append(
                _enum(
                    lineage,
                    "relationship",
                    TARGET_RELATIONSHIPS,
                    lineage_context,
                )
            )
            if "patch_origin" in lineage:
                _enum(lineage, "patch_origin", PATCH_ORIGINS, lineage_context)

        inclusion = _mapping(candidate.get("inclusion"), f"{context}.inclusion")
        inclusion_status = _enum(
            inclusion, "status", INCLUSION_STATUSES, f"{context}.inclusion"
        )
        if inclusion_status == "rejected":
            _nonempty_string(inclusion, "reason_code", f"{context}.inclusion")
            _nonempty_string(inclusion, "evidence", f"{context}.inclusion")
        if inclusion_status in {"core", "appendix"} and "pending_review" in relationships:
            raise ValueError(
                f"{context} cannot be {inclusion_status} with pending_review lineage"
            )

    return root


def load_candidate_provenance(path: Path) -> dict:
    """Load YAML from *path* and validate its candidate provenance schema."""
    with path.open(encoding="utf-8") as stream:
        document = yaml.safe_load(stream)
    return validate_candidate_provenance(document)


VALID_DOCUMENT = yaml.safe_load(
    """
schema_version: "0.1"
upstream:
  repo: https://github.com/tianocore/edk2
  branch: master
patches:
  CVE-2023-45234:
    function: PxeBcHandleDhcp6Offer
    source_path: NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c
    upstream_post_commit: 1b53515d53d303166b2bbd31e2cc7f16fd0aecd7
  CVE-2024-38797:
    function: HashPeImageByType
    source_path: SecurityPkg/Library/DxeImageVerificationLib/DxeImageVerificationLib.c
    upstream_post_commit: 5f08635ee7c176f78f788aa6528b43f18536a80b
candidates:
  - id: example-fork
    repo: https://github.com/example/edk2
    repo_slug: example/edk2
    requested_ref: development
    resolved_sha: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    repository_kind: fork-network
    functions: [CVE-2023-45234]
    repository_lineage:
      method: github_compare
      status: pending-verification
    target_lineage:
      CVE-2023-45234:
        relationship: pending_review
        patch_origin: unknown
    inclusion:
      status: candidate
      tier: pending-audit
"""
)


def _candidate(document: dict) -> dict:
    return document["candidates"][0]


def test_accepts_fully_valid_minimal_document():
    assert validate_candidate_provenance(deepcopy(VALID_DOCUMENT))


@pytest.mark.parametrize("resolved_sha", ["eca8aaeb", "development"])
def test_rejects_short_or_mutable_resolved_sha(resolved_sha):
    document = deepcopy(VALID_DOCUMENT)
    _candidate(document)["resolved_sha"] = resolved_sha

    with pytest.raises(ValueError, match="40-character lowercase SHA"):
        validate_candidate_provenance(document)


def test_rejects_duplicate_candidate_ids():
    document = deepcopy(VALID_DOCUMENT)
    document["candidates"].append(deepcopy(_candidate(document)))

    with pytest.raises(ValueError, match="duplicate candidate id"):
        validate_candidate_provenance(document)


def test_rejects_missing_repository_lineage():
    document = deepcopy(VALID_DOCUMENT)
    del _candidate(document)["repository_lineage"]

    with pytest.raises(ValueError, match="repository_lineage"):
        validate_candidate_provenance(document)


def test_rejects_missing_target_lineage_entry_for_listed_cve():
    document = deepcopy(VALID_DOCUMENT)
    candidate = _candidate(document)
    candidate["functions"].append("CVE-2024-38797")

    with pytest.raises(ValueError, match="target_lineage is missing"):
        validate_candidate_provenance(document)


@pytest.mark.parametrize(
    ("field", "invalid_value"),
    [
        ("repository_kind", "fork"),
        ("relationship", "pending-review"),
        ("inclusion_status", "included"),
        ("lineage_method", "git_merge_base"),
        ("lineage_status", "verified-maybe"),
        ("patch_origin", "vendor_patch"),
    ],
)
def test_rejects_invalid_enum_values(field, invalid_value):
    document = deepcopy(VALID_DOCUMENT)
    candidate = _candidate(document)
    if field == "repository_kind":
        candidate["repository_kind"] = invalid_value
    elif field == "relationship":
        candidate["target_lineage"]["CVE-2023-45234"][field] = invalid_value
    elif field == "inclusion_status":
        candidate["inclusion"]["status"] = invalid_value
    elif field == "lineage_method":
        candidate["repository_lineage"]["method"] = invalid_value
    elif field == "lineage_status":
        candidate["repository_lineage"]["status"] = invalid_value
    else:
        candidate["target_lineage"]["CVE-2023-45234"][field] = invalid_value

    with pytest.raises(ValueError, match="invalid"):
        validate_candidate_provenance(document)


@pytest.mark.parametrize("missing_field", ["reason_code", "evidence"])
def test_rejects_rejected_candidate_without_reason_and_evidence(missing_field):
    document = deepcopy(VALID_DOCUMENT)
    inclusion = _candidate(document)["inclusion"]
    inclusion.update(
        status="rejected",
        reason_code="not-ahead-of-upstream",
        evidence="evidence/github/compare.json",
    )
    del inclusion[missing_field]

    with pytest.raises(ValueError, match=missing_field):
        validate_candidate_provenance(document)


@pytest.mark.parametrize("inclusion_status", ["core", "appendix"])
def test_rejects_selected_candidate_with_pending_review(inclusion_status):
    document = deepcopy(VALID_DOCUMENT)
    _candidate(document)["inclusion"]["status"] = inclusion_status

    with pytest.raises(ValueError, match="pending_review"):
        validate_candidate_provenance(document)


def test_rejects_unapproved_patch_key():
    document = deepcopy(VALID_DOCUMENT)
    document["patches"]["CVE-2099-00001"] = deepcopy(
        document["patches"]["CVE-2023-45234"]
    )

    with pytest.raises(ValueError, match="exactly the two approved CVE ids"):
        validate_candidate_provenance(document)


def test_real_candidate_manifest_is_valid_and_contains_seed_candidates():
    document = load_candidate_provenance(CANDIDATE_MANIFEST)
    candidates = document["candidates"]
    by_slug = {candidate["repo_slug"]: candidate for candidate in candidates}

    expected_slugs = {
        "worproject/edk2",
        "timberland-sig/edk2",
        "system76/edk2",
        "Dasharo/edk2",
        "microsoft/mu_basecore",
        "acidanthera/audk",
        "linuxboot/edk2",
        "andreiw/MacchiatoBin-edk2",
    }
    assert expected_slugs <= set(by_slug)
    assert any(
        candidate["repo_slug"] == "loongson/edk2"
        and candidate["inclusion"]["status"] == "rejected"
        for candidate in candidates
    )


@pytest.mark.parametrize("path", [SCHEMA_DOCUMENT, CANDIDATE_README])
def test_candidate_provenance_documentation_exists_and_is_nonempty(path):
    assert path.is_file()
    assert path.read_text(encoding="utf-8").strip()


FIXED_RETRIEVAL_TIME = datetime(2026, 7, 14, 18, 30, tzinfo=timezone.utc)
FIXED_RETRIEVAL_TIMESTAMP = "2026-07-14T18:30:00Z"
SYSTEM76_SHA = "d542d4d0b13566f768af450fe2c66f6d812c67fa"
LOONGSON_SHA = "2aff039d11111111111111111111111111111111"
DASHARO_SHA = "0655f6f1831d6ef2f26db1c5b6a40e8b06a98496"


def _evidence_candidate(
    *,
    candidate_id="system76-vendor",
    repo_slug="system76/edk2",
    resolved_sha=SYSTEM76_SHA,
    repository_kind="fork-network",
):
    return {
        "id": candidate_id,
        "repo_slug": repo_slug,
        "resolved_sha": resolved_sha,
        "repository_kind": repository_kind,
    }


def _completed_process(returncode=0, payload=None, stderr=""):
    return SimpleNamespace(
        returncode=returncode,
        stdout=json.dumps(payload if payload is not None else {}),
        stderr=stderr,
    )


def _mock_gh_api(monkeypatch, responses):
    calls = []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        assert argv[:2] == ["gh", "api"]
        endpoint = next(arg for arg in argv if arg.startswith("/repos/"))
        return responses[endpoint]

    monkeypatch.setattr(collector.subprocess, "run", run)
    return calls


def _collect(candidate):
    return collector.collect_candidate_evidence(
        candidate,
        clock=lambda: FIXED_RETRIEVAL_TIME,
    )


def _assert_sorted_mapping_keys(value):
    if isinstance(value, dict):
        assert list(value) == sorted(value)
        for nested in value.values():
            _assert_sorted_mapping_keys(nested)
    elif isinstance(value, list):
        for nested in value:
            _assert_sorted_mapping_keys(nested)


def test_collects_fork_network_evidence_and_derives_eligible_lineage(monkeypatch):
    candidate = _evidence_candidate()
    compare_endpoint = (
        "/repos/tianocore/edk2/compare/"
        f"master...system76:{SYSTEM76_SHA}"
    )
    commit_endpoint = f"/repos/system76/edk2/commits/{SYSTEM76_SHA}"
    compare_payload = {
        "status": "diverged",
        "ahead_by": 113,
        "behind_by": 2048,
        "merge_base_commit": {"sha": "a" * 40},
        "html_url": (
            "https://github.com/tianocore/edk2/compare/"
            f"master...system76:{SYSTEM76_SHA}"
        ),
    }
    commit_payload = {
        "sha": SYSTEM76_SHA,
        "html_url": f"https://github.com/system76/edk2/commit/{SYSTEM76_SHA}",
    }
    _mock_gh_api(
        monkeypatch,
        {
            compare_endpoint: _completed_process(payload=compare_payload),
            commit_endpoint: _completed_process(payload=commit_payload),
        },
    )

    evidence = _collect(candidate)

    assert evidence["raw"] == {
        "candidate_commit": commit_payload,
        "compare": compare_payload,
    }
    assert evidence["summary"] == {
        "candidate_commit": {
            "html_url": commit_payload["html_url"],
            "ok": True,
            "sha": SYSTEM76_SHA,
        },
        "candidate_id": "system76-vendor",
        "compare": {
            "ahead_by": 113,
            "behind_by": 2048,
            "html_url": compare_payload["html_url"],
            "merge_base_sha": "a" * 40,
            "ok": True,
            "status": "diverged",
        },
        "repository_kind": "fork-network",
        "repo_slug": "system76/edk2",
        "requested_sha": SYSTEM76_SHA,
        "retrieved_at": FIXED_RETRIEVAL_TIMESTAMP,
    }
    assert collector.derive_eligibility(candidate, evidence["summary"]) == {
        "disposition": "eligible",
        "eligibility_basis": "repository_lineage",
        "eligible": True,
        "reason_code": None,
    }


def test_rejects_fork_network_candidate_with_no_downstream_commits(monkeypatch):
    candidate = _evidence_candidate(
        candidate_id="loongson-negative-control",
        repo_slug="loongson/edk2",
        resolved_sha=LOONGSON_SHA,
    )
    compare_endpoint = (
        "/repos/tianocore/edk2/compare/"
        f"master...loongson:{LOONGSON_SHA}"
    )
    commit_endpoint = f"/repos/loongson/edk2/commits/{LOONGSON_SHA}"
    _mock_gh_api(
        monkeypatch,
        {
            compare_endpoint: _completed_process(
                payload={
                    "status": "behind",
                    "ahead_by": 0,
                    "behind_by": 300,
                    "merge_base_commit": {"sha": LOONGSON_SHA},
                    "html_url": "https://github.com/tianocore/edk2/compare/example",
                }
            ),
            commit_endpoint: _completed_process(
                payload={
                    "sha": LOONGSON_SHA,
                    "html_url": (
                        f"https://github.com/loongson/edk2/commit/{LOONGSON_SHA}"
                    ),
                }
            ),
        },
    )

    evidence = _collect(candidate)

    assert collector.derive_eligibility(candidate, evidence["summary"]) == {
        "disposition": "rejected",
        "eligibility_basis": None,
        "eligible": False,
        "reason_code": "PURE_UPSTREAM_ANCESTOR",
    }


def _standalone_responses(*, candidate_commit_ok=True):
    repo_endpoint = "/repos/Dasharo/edk2"
    upstream_endpoint = f"/repos/tianocore/edk2/commits/{DASHARO_SHA}"
    candidate_endpoint = f"/repos/Dasharo/edk2/commits/{DASHARO_SHA}"
    repo_payload = {
        "fork": False,
        "archived": False,
        "default_branch": "dasharo",
        "pushed_at": "2026-07-13T20:15:00Z",
    }
    upstream_error = {"message": "No commit found for SHA", "status": "422"}
    if candidate_commit_ok:
        candidate_result = _completed_process(
            payload={
                "sha": DASHARO_SHA,
                "html_url": f"https://github.com/Dasharo/edk2/commit/{DASHARO_SHA}",
            }
        )
    else:
        candidate_result = _completed_process(
            returncode=1,
            payload={"message": "Not Found", "status": "404"},
            stderr="gh: Not Found (HTTP 404)",
        )
    return {
        repo_endpoint: _completed_process(payload=repo_payload),
        upstream_endpoint: _completed_process(
            returncode=1,
            payload=upstream_error,
            stderr="gh: No commit found for SHA (HTTP 422)",
        ),
        candidate_endpoint: candidate_result,
    }


def test_collects_standalone_evidence_and_treats_expected_422_as_eligible(
    monkeypatch,
):
    candidate = _evidence_candidate(
        candidate_id="dasharo-main",
        repo_slug="Dasharo/edk2",
        resolved_sha=DASHARO_SHA,
        repository_kind="standalone",
    )
    responses = _standalone_responses()
    _mock_gh_api(monkeypatch, responses)

    evidence = _collect(candidate)

    assert evidence["raw"] == {
        "candidate_commit": json.loads(
            responses[f"/repos/Dasharo/edk2/commits/{DASHARO_SHA}"].stdout
        ),
        "repository": json.loads(responses["/repos/Dasharo/edk2"].stdout),
        "upstream_commit": json.loads(
            responses[f"/repos/tianocore/edk2/commits/{DASHARO_SHA}"].stdout
        ),
    }
    assert evidence["summary"]["repository"] == {
        "archived": False,
        "default_branch": "dasharo",
        "fork": False,
        "ok": True,
        "pushed_at": "2026-07-13T20:15:00Z",
    }
    assert evidence["summary"]["upstream_commit"] == {
        "http_status": 422,
        "ok": False,
    }
    assert evidence["summary"]["candidate_commit"]["sha"] == DASHARO_SHA
    assert evidence["summary"]["retrieved_at"] == FIXED_RETRIEVAL_TIMESTAMP
    assert collector.derive_eligibility(candidate, evidence["summary"])[
        "eligibility_basis"
    ] == "repository_lineage"
    assert collector.derive_eligibility(candidate, evidence["summary"])[
        "eligible"
    ] is True


def test_standalone_candidate_is_incomplete_when_candidate_commit_does_not_resolve(
    monkeypatch,
):
    candidate = _evidence_candidate(
        candidate_id="dasharo-main",
        repo_slug="Dasharo/edk2",
        resolved_sha=DASHARO_SHA,
        repository_kind="standalone",
    )
    _mock_gh_api(monkeypatch, _standalone_responses(candidate_commit_ok=False))

    evidence = _collect(candidate)

    assert collector.derive_eligibility(candidate, evidence["summary"]) == {
        "disposition": "evidence-incomplete",
        "eligibility_basis": None,
        "eligible": False,
        "reason_code": "EVIDENCE_INCOMPLETE",
    }


@pytest.mark.parametrize("failed_request", ["compare", "candidate_commit"])
def test_rate_limit_is_evidence_incomplete_not_evidence_of_absence(
    monkeypatch,
    failed_request,
):
    candidate = _evidence_candidate()
    compare_endpoint = (
        "/repos/tianocore/edk2/compare/"
        f"master...system76:{SYSTEM76_SHA}"
    )
    commit_endpoint = f"/repos/system76/edk2/commits/{SYSTEM76_SHA}"
    valid_compare = _completed_process(
        payload={
            "status": "diverged",
            "ahead_by": 113,
            "behind_by": 2048,
            "merge_base_commit": {"sha": "a" * 40},
            "html_url": "https://github.com/tianocore/edk2/compare/example",
        }
    )
    valid_commit = _completed_process(
        payload={
            "sha": SYSTEM76_SHA,
            "html_url": f"https://github.com/system76/edk2/commit/{SYSTEM76_SHA}",
        }
    )
    rate_limit = _completed_process(
        returncode=1,
        payload={"message": "API rate limit exceeded", "status": "403"},
        stderr="gh: API rate limit exceeded (HTTP 403)",
    )
    _mock_gh_api(
        monkeypatch,
        {
            compare_endpoint: (
                rate_limit if failed_request == "compare" else valid_compare
            ),
            commit_endpoint: (
                rate_limit if failed_request == "candidate_commit" else valid_commit
            ),
        },
    )

    evidence = _collect(candidate)
    eligibility = collector.derive_eligibility(candidate, evidence["summary"])

    assert eligibility["eligible"] is False
    assert eligibility["disposition"] == "evidence-incomplete"
    assert eligibility["reason_code"] == "EVIDENCE_INCOMPLETE"
    assert eligibility["reason_code"] != "PURE_UPSTREAM_ANCESTOR"


def test_unexpected_standalone_api_error_is_evidence_incomplete(monkeypatch):
    candidate = _evidence_candidate(
        candidate_id="dasharo-main",
        repo_slug="Dasharo/edk2",
        resolved_sha=DASHARO_SHA,
        repository_kind="standalone",
    )
    responses = _standalone_responses()
    responses[f"/repos/tianocore/edk2/commits/{DASHARO_SHA}"] = _completed_process(
        returncode=1,
        payload={"message": "Server Error", "status": "500"},
        stderr="gh: Server Error (HTTP 500)",
    )
    _mock_gh_api(monkeypatch, responses)

    evidence = _collect(candidate)
    eligibility = collector.derive_eligibility(candidate, evidence["summary"])

    assert eligibility == {
        "disposition": "evidence-incomplete",
        "eligibility_basis": None,
        "eligible": False,
        "reason_code": "EVIDENCE_INCOMPLETE",
    }


def test_candidate_commit_sha_mismatch_is_a_hard_failure(monkeypatch):
    candidate = _evidence_candidate()
    compare_endpoint = (
        "/repos/tianocore/edk2/compare/"
        f"master...system76:{SYSTEM76_SHA}"
    )
    commit_endpoint = f"/repos/system76/edk2/commits/{SYSTEM76_SHA}"
    _mock_gh_api(
        monkeypatch,
        {
            compare_endpoint: _completed_process(
                payload={
                    "status": "diverged",
                    "ahead_by": 113,
                    "behind_by": 2048,
                    "merge_base_commit": {"sha": "a" * 40},
                    "html_url": "https://github.com/tianocore/edk2/compare/example",
                }
            ),
            commit_endpoint: _completed_process(
                payload={
                    "sha": "f" * 40,
                    "html_url": "https://github.com/system76/edk2/commit/wrong",
                }
            ),
        },
    )

    with pytest.raises(collector.EvidenceValidationError, match="requested SHA"):
        _collect(candidate)


def test_missing_required_compare_field_is_a_hard_failure(monkeypatch):
    candidate = _evidence_candidate()
    compare_endpoint = (
        "/repos/tianocore/edk2/compare/"
        f"master...system76:{SYSTEM76_SHA}"
    )
    commit_endpoint = f"/repos/system76/edk2/commits/{SYSTEM76_SHA}"
    _mock_gh_api(
        monkeypatch,
        {
            compare_endpoint: _completed_process(
                payload={
                    "status": "diverged",
                    "behind_by": 2048,
                    "merge_base_commit": {"sha": "a" * 40},
                    "html_url": "https://github.com/tianocore/edk2/compare/example",
                }
            ),
            commit_endpoint: _completed_process(
                payload={
                    "sha": SYSTEM76_SHA,
                    "html_url": (
                        f"https://github.com/system76/edk2/commit/{SYSTEM76_SHA}"
                    ),
                }
            ),
        },
    )

    with pytest.raises(collector.EvidenceValidationError, match="ahead_by"):
        _collect(candidate)


def test_gh_invocations_and_evidence_never_contain_auth_material(monkeypatch):
    candidate = _evidence_candidate()
    compare_endpoint = (
        "/repos/tianocore/edk2/compare/"
        f"master...system76:{SYSTEM76_SHA}"
    )
    commit_endpoint = f"/repos/system76/edk2/commits/{SYSTEM76_SHA}"
    calls = _mock_gh_api(
        monkeypatch,
        {
            compare_endpoint: _completed_process(
                payload={
                    "status": "diverged",
                    "ahead_by": 1,
                    "behind_by": 2,
                    "merge_base_commit": {"sha": "a" * 40},
                    "html_url": "https://github.com/tianocore/edk2/compare/example",
                }
            ),
            commit_endpoint: _completed_process(
                payload={
                    "sha": SYSTEM76_SHA,
                    "html_url": (
                        f"https://github.com/system76/edk2/commit/{SYSTEM76_SHA}"
                    ),
                }
            ),
        },
    )

    evidence = _collect(candidate)

    for argv, kwargs in calls:
        invocation = json.dumps({"argv": argv, "kwargs": kwargs}).lower()
        assert "authorization" not in invocation
        assert "token" not in invocation
        assert "-h" not in argv
        assert "--header" not in argv
    serialized_evidence = json.dumps(evidence).lower()
    assert "authorization" not in serialized_evidence
    assert "token" not in serialized_evidence


def test_build_summary_sorts_candidates_and_all_mapping_keys():
    candidate_results = [
        {
            "repository_lineage": {"reason_code": None, "eligible": True},
            "candidate_id": "zeta",
        },
        {
            "repository_lineage": {
                "reason_code": "PURE_UPSTREAM_ANCESTOR",
                "eligible": False,
            },
            "candidate_id": "alpha",
        },
    ]

    summary = collector.build_summary(candidate_results)

    assert [item["candidate_id"] for item in summary["candidates"]] == [
        "alpha",
        "zeta",
    ]
    _assert_sorted_mapping_keys(summary)
