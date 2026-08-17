#!/usr/bin/env -S uv run --quiet python
"""Deterministic rerun harness for the Task 3.1b patch-propagation experiments.

Runs every mock-supply-chain manifest through the *shipped* ``tianoshield_propagate``
engine and renderers (the same functions the ``tianoshield-propagate`` CLI calls),
then for each manifest:

  * writes internal artifacts  (JSON / Markdown / advisory / table.txt),
  * writes public-safe artifacts (JSON / Markdown / advisory / table.txt),
  * measures analyzer compute time in-process (prepared-input only), separately
    from end-to-end CLI wall-clock (which is dominated by interpreter/import
    startup, not analysis),
  * records per-target verdicts, declared expectations, and match status,
  * scans every artifact for leaked absolute paths / personal identifiers and
    confirms public-safe artifacts dropped fixture scaffolding.

It then emits ``results.json`` (machine-readable) and ``RESULTS.md`` (paper-ready
table + per-manifest detail) into the output directory, and exits non-zero if
any leak hit, public-safe nulling problem, expectation mismatch, or CLI
exit-code mismatch was found.

Advisory-only and offline: it reads prepared local fixtures and writes local
artifacts. It performs no network access, submits no patches, and notifies no
vendors.

Usage:
    uv run python scripts/run-propagation-experiments.py [--out DIR] [--repeats N]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))
# Run from the repo root so the engine records repo-relative manifest paths
# (matching the documented `uv run tianoshield-propagate run <relative>` shape).
# An absolute manifest path would otherwise be embedded verbatim in internal
# JSON via inputs.manifest_path; --public-safe nulls it, but internal artifacts
# stay portable only if we feed relative paths.
os.chdir(REPO_ROOT)

from tianoshield_propagate.engine import run_manifest  # noqa: E402
from tianoshield_propagate.render.advisory import render_advisories  # noqa: E402
from tianoshield_propagate.render.markdown import render_markdown  # noqa: E402
from tianoshield_propagate.render.table import render_table  # noqa: E402
from tianoshield_propagate.report import (  # noqa: E402
    reports_to_json,
    sanitize_report,
)

# (manifest path, output slug, case family, case kind, scored). Order = report order.
MANIFESTS = [
    ("mock-supply-chain/stage1-synthesized/manifest.yaml",
     "stage1-synthesized", "Stage 1 — synthesized variants",
     "controlled/synthetic", False),
    ("mock-supply-chain/stage1-pixiefail-synth/manifest.yaml",
     "stage1-pixiefail-synth", "Stage 1 — synthesized variants (PixieFail)",
     "controlled/synthetic", False),
    ("mock-supply-chain/stage1.5-edk2-backport/manifest.yaml",
     "stage1.5-edk2-backport", "Stage 1.5 — real EDK2 backport (HashPe)",
     "real backport fixture", False),
    ("mock-supply-chain/stage1.5-pixiefail/manifest.yaml",
     "stage1.5-pixiefail", "Stage 1.5 — real EDK2 backport (PixieFail)",
     "real backport fixture", False),
    ("mock-supply-chain/stage2-external-forks/manifest-hashpe.yaml",
     "stage2-external-forks-hashpe",
     "Stage 2 — external-fork discovery-negative (HashPe)",
     "discovery-negative (synthetic absence stub)", False),
    ("mock-supply-chain/stage2-external-forks-pixiefail/manifest-pixiefail.yaml",
     "stage2-external-forks-pixiefail",
     "Stage 2 — external-fork discovery-negative (PixieFail)",
     "discovery-negative (synthetic absence stub)", False),
    ("mock-supply-chain/stage2-real-candidates/pxe/manifest.yaml",
     "stage2-real-candidate-pxe",
     "Stage 2 — real candidate (kraxel/edk2 PXE)",
     "real downstream candidate", False),
    ("mock-supply-chain/stage2-real-candidates/hashpe/manifest.yaml",
     "stage2-real-candidate-hashpe",
     "Stage 2 — real candidate (mu_tiano_plus HashPe)",
     "real downstream candidate", False),
    ("mock-supply-chain/stage2-downstream-benchmark/pixiefail/manifest.yaml",
     "stage2-downstream-benchmark-pixiefail",
     "Stage 2 — authentic downstream benchmark (PixieFail)",
     "authentic downstream benchmark", True),
    ("mock-supply-chain/stage2-downstream-benchmark/hashpe/manifest.yaml",
     "stage2-downstream-benchmark-hashpe",
     "Stage 2 — authentic downstream benchmark (HashPe)",
     "authentic downstream benchmark", True),
]

PROVENANCE_ROOT = (
    REPO_ROOT / "experiments/candidate-discovery/2026-07-downstream-candidates"
)
TARGET_LINEAGE_PATH = PROVENANCE_ROOT / "target-lineage.json"
CANDIDATES_PATH = PROVENANCE_ROOT / "candidates.yaml"

STRATUM_BY_RELATIONSHIP = {
    "exact_pre": "exact_or_ast_pre",
    "ast_pre_equivalent": "exact_or_ast_pre",
    "exact_post": "exact_or_ast_post",
    "ast_post_equivalent": "exact_or_ast_post",
    "divergent_pre_patch": "divergent_pre_patch",
    "divergent_patched": "divergent_patched",
    "function_absent": "function_absent",
}
MANUAL_STATES = {"pre-patch", "patched-equivalent"}
# One independent downstream backport EVENT, observed as three correlated
# snapshots (pre / fix / head) of a single repository lineage. The pre
# snapshot is not a backport, and fix/head are not two independent backports;
# the correct units are "1 temporal sequence" and "3 correlated snapshots".
INDEPENDENT_BACKPORT_SEQUENCES = {
    "mu-basecore-release-202302/CVE-2023-45234": {
        "pre": "mu-basecore-202302-pre",
        "fix": "mu-basecore-202302-fix",
        "head": "mu-basecore-202302-head",
    },
}

# Tokens that must never appear in any artifact (absolute/personal/scratch).
LEAK_PATTERNS = [
    re.escape(str(Path.home())),       # /Users/<user>
    r"/private/tmp",
    r"/tmp/claude",
    r"/var/folders",
    r"Obsidian",
    r"scratchpad",
    r"external-forks/coreboot",        # local discovery clone path
    r"external-forks/edk2-platforms",
]
# Fixture-scaffolding JSON keys that public-safe artifacts must null out.
SCAFFOLD_KEYS = ("semantic_case", "expected_verdict", "matches_expectation",
                 "local_path", "manifest_path", "upstream_pre", "upstream_post")

# In --deterministic mode every engine report is pinned to this sentinel
# timestamp so per-manifest artifacts are byte-identical across reruns; the
# real wall-clock timestamp of the run lives in the volatile timing.json.
DETERMINISTIC_GENERATED_AT = "1970-01-01T00:00:00Z"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def classify_outcome(manual_patch_state: str, verdict: str) -> str:
    """Classify a machine verdict against independently reviewed ground truth."""
    if manual_patch_state not in MANUAL_STATES:
        raise ValueError(f"unscorable manual patch state: {manual_patch_state!r}")
    if verdict == "UNCERTAIN":
        return "abstained"
    if ((manual_patch_state == "pre-patch" and verdict == "VULNERABLE")
            or (manual_patch_state == "patched-equivalent"
                and verdict == "ALREADY_PATCHED")):
        return "correct"
    return "incorrect"


def is_confidently_wrong(
    manual_patch_state: str, verdict: str, confidence: str
) -> bool:
    """Return true only for a high-confidence binary verdict contradiction."""
    if manual_patch_state not in MANUAL_STATES:
        raise ValueError(f"unscorable manual patch state: {manual_patch_state!r}")
    expected = {
        "pre-patch": "VULNERABLE",
        "patched-equivalent": "ALREADY_PATCHED",
    }[manual_patch_state]
    return (
        verdict in {"VULNERABLE", "ALREADY_PATCHED"}
        and confidence == "high"
        and verdict != expected
    )


def derive_stratum(
    auto_relationship: str,
    reviewed_relationship: str | None = None,
    *,
    function_found: bool = True,
) -> str:
    """Map automatic lineage to a benchmark stratum.

    The audit emits generic ``divergent`` when hashes differ. Only for that
    case, use the independently reviewed candidate relationship to distinguish
    pre-patch from patched-equivalent divergence.
    """
    relationship = auto_relationship
    if not function_found:
        relationship = "function_absent"
    elif relationship == "divergent":
        relationship = reviewed_relationship or ""
    try:
        return STRATUM_BY_RELATIONSHIP[relationship]
    except KeyError as exc:
        raise ValueError(
            "unsupported or unresolved target relationship: "
            f"automatic={auto_relationship!r}, reviewed={reviewed_relationship!r}"
        ) from exc


def _recognition(targets: list[dict], stratum: str, verdict: str) -> dict:
    selected = [target for target in targets if target["stratum"] == stratum]
    count = sum(target["verdict"] == verdict for target in selected)
    return {
        "count": count,
        "total": len(selected),
        "rate": (round(count / len(selected), 4) if selected else None),
    }


def _tallies(targets: list[dict]) -> dict:
    verdicts = Counter(target["verdict"] for target in targets)
    outcomes = Counter(target["outcome"] for target in targets)
    return {
        "target_count": len(targets),
        "verdicts": dict(sorted(verdicts.items())),
        "outcomes": dict(sorted(outcomes.items())),
    }


def _eligible_for_classifier(target: dict) -> bool:
    return (
        target.get("repository_lineage_status") != "rejected"
        and target.get("inclusion_tier") != "rejected"
        and target.get("stratum") != "function_absent"
    )


def _rate(count: int, total: int) -> dict:
    return {
        "count": count,
        "total": total,
        "rate": (round(count / total, 4) if total else None),
    }


def compute_backport_sequence_metrics(classifier_targets: list[dict]) -> dict:
    """Score the independent-backport evidence in its correct units.

    A pre/fix/head triple is ONE independent backport event observed as three
    correlated snapshots. Reporting it as "3/3 independent backports" would
    triple-count the event; this reports "1/1 sequence correctly ordered",
    "3/3 snapshot classifications", and "1/1 fix-event recognition"
    (pre classified VULNERABLE and fix classified ALREADY_PATCHED).
    """
    by_id = {target["target_id"]: target for target in classifier_targets}
    sequences_total = sequences_correct = 0
    snapshots_total = snapshots_correct = 0
    fix_events_total = fix_events_correct = 0
    for _sequence_id, snapshots in sorted(INDEPENDENT_BACKPORT_SEQUENCES.items()):
        members = [
            by_id[target_id]
            for target_id in snapshots.values()
            if target_id in by_id
        ]
        if not members:
            continue
        sequences_total += 1
        snapshots_total += len(members)
        correct = sum(target["outcome"] == "correct" for target in members)
        snapshots_correct += correct
        sequences_correct += int(correct == len(members))
        pre = by_id.get(snapshots["pre"])
        fix = by_id.get(snapshots["fix"])
        if pre is not None and fix is not None:
            fix_events_total += 1
            fix_events_correct += int(
                pre["verdict"] == "VULNERABLE"
                and fix["verdict"] == "ALREADY_PATCHED"
            )
    return {
        "unit_note": (
            "one temporal sequence = one independent backport event observed "
            "as correlated pre/fix/head snapshots of a single repository "
            "lineage; snapshots are not independent backport events"
        ),
        "sequences_correctly_ordered": _rate(sequences_correct, sequences_total),
        "snapshot_classifications_correct": _rate(
            snapshots_correct, snapshots_total
        ),
        "fix_event_recognition": _rate(fix_events_correct, fix_events_total),
    }


def compute_dependence_structure_metrics(scored_targets: list[dict]) -> dict:
    """Report dependence and cluster structure so 20 rows are not read as 20
    independent observations.

    Raw target-row metrics are preserved elsewhere; this adds the cluster
    view: unique normalized function contents, repository+CVE clusters, and
    temporal lineage sequences. This is a description of dependence among
    rows, NOT a statistical effective-sample-size estimate — no ESS
    estimator, assumptions, or uncertainty are defined or implied.
    """
    content_clusters: dict[tuple[str, str], list[dict]] = defaultdict(list)
    repo_cve_clusters: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for target in scored_targets:
        content_key = (
            target["cve"],
            target.get("normalized_text_hash")
            or f"function-absent:{target['target_id']}",
        )
        content_clusters[content_key].append(target)
        repo_cve_clusters[(target["repo_slug"], target["cve"])].append(target)

    duplicated_content_clusters = {
        f"{cve}/{content_hash[:12]}": sorted(
            target["target_id"] for target in targets
        )
        for (cve, content_hash), targets in sorted(content_clusters.items())
        if len(targets) > 1
    }
    temporal_clusters = {}
    scored_ids = {target["target_id"] for target in scored_targets}
    for sequence_id, snapshots in sorted(INDEPENDENT_BACKPORT_SEQUENCES.items()):
        members = sorted(set(snapshots.values()) & scored_ids)
        if members:
            temporal_clusters[sequence_id] = members

    return {
        "sampling_note": (
            "purposive, stratum-filling cohort; byte-identical and "
            "upstream-identical function contents recur across repositories, "
            "and several rows are correlated snapshots of one lineage. "
            "Row-level rates describe this cohort only and do not estimate "
            "population-level downstream accuracy."
        ),
        "raw_target_count": len(scored_targets),
        "unique_content_count": len(content_clusters),
        "distinct_repository_count": len(
            {target["repo_slug"] for target in scored_targets}
        ),
        "unique_content_by_cve": {
            cve: len(
                {
                    key
                    for key in content_clusters
                    if key[0] == cve
                }
            )
            for cve in sorted({target["cve"] for target in scored_targets})
        },
        "duplicated_content_clusters": duplicated_content_clusters,
        "repository_cve_clusters": {
            f"{repo}/{cve}": {
                "target_ids": sorted(t["target_id"] for t in targets),
                **_tallies(targets),
            }
            for (repo, cve), targets in sorted(repo_cve_clusters.items())
        },
        "temporal_lineage_clusters": temporal_clusters,
    }


def compute_benchmark_metrics(scored_targets: list[dict]) -> dict:
    """Aggregate scientific metrics from already joined, path-free records."""
    classifier_targets = [
        target for target in scored_targets if _eligible_for_classifier(target)
    ]
    backport_metrics = compute_backport_sequence_metrics(classifier_targets)
    abstention_count = sum(
        target["verdict"] == "UNCERTAIN" for target in classifier_targets
    )

    by_repo: dict[str, list[dict]] = defaultdict(list)
    by_cve: dict[tuple[str, str], list[dict]] = defaultdict(list)
    by_tier: dict[str, list[dict]] = defaultdict(list)
    for target in scored_targets:
        by_repo[target["repo_slug"]].append(target)
        by_cve[(target["cve"], target["function"])].append(target)
        by_tier[target["inclusion_tier"]].append(target)

    return {
        "scored_target_count": len(scored_targets),
        "classifier_target_count": len(classifier_targets),
        "excluded_target_count": len(scored_targets) - len(classifier_targets),
        "exact_or_ast_pre_recognition": _recognition(
            classifier_targets, "exact_or_ast_pre", "VULNERABLE"
        ),
        "exact_or_ast_post_recognition": _recognition(
            classifier_targets, "exact_or_ast_post", "ALREADY_PATCHED"
        ),
        "independent_backport_temporal_sequences": backport_metrics,
        # Deprecated: kept for report-schema compatibility. The numbers are
        # SNAPSHOT classifications of one correlated pre/fix/head sequence,
        # not independent backport events. Consumers must migrate to
        # independent_backport_temporal_sequences.
        "independent_backport_recognition": {
            **backport_metrics["snapshot_classifications_correct"],
            "deprecated": True,
            "replaced_by": "independent_backport_temporal_sequences",
            "unit": "correlated snapshots of one backport event",
        },
        "divergent_patched_recognition": _recognition(
            classifier_targets, "divergent_patched", "ALREADY_PATCHED"
        ),
        "abstention": {
            "count": abstention_count,
            "total": len(classifier_targets),
            "rate": (round(abstention_count / len(classifier_targets), 4)
                     if classifier_targets else None),
        },
        "confidently_wrong": sum(
            is_confidently_wrong(
                target["manual_patch_state"],
                target["verdict"],
                target["confidence"],
            )
            for target in classifier_targets
        ),
        "results_by_repository": {
            "distinct_repository_count": len(by_repo),
            "repositories": {
                repo: _tallies(targets)
                for repo, targets in sorted(by_repo.items())
            },
        },
        "results_by_cve": {
            cve: {"function": function, **_tallies(targets)}
            for (cve, function), targets in sorted(by_cve.items())
        },
        "core_vs_appendix": {
            tier: _tallies(targets)
            for tier, targets in sorted(by_tier.items())
        },
        "dependence_and_cluster_structure": compute_dependence_structure_metrics(
            scored_targets
        ),
    }


def load_provenance() -> tuple[list[dict], dict[str, dict]]:
    """Load target and candidate provenance once for the complete harness run."""
    lineage = json.loads(TARGET_LINEAGE_PATH.read_text())["records"]
    candidate_rows = yaml.safe_load(CANDIDATES_PATH.read_text())["candidates"]
    return lineage, {candidate["id"]: candidate for candidate in candidate_rows}


def join_scored_targets(
    report,
    manifest_path: str,
    lineage_records: list[dict],
    candidates: dict[str, dict],
) -> list[dict]:
    """Join one scored report to reviewed manifest and provenance metadata."""
    manifest = yaml.safe_load((REPO_ROOT / manifest_path).read_text())
    advisory_ids = manifest["patch"].get("advisory_ids") or []
    if len(advisory_ids) != 1:
        raise ValueError(f"scored manifest must declare one advisory: {manifest_path}")
    cve = advisory_ids[0]
    report_targets = {target.id: target for target in report.targets}
    joined = []
    for vendor in manifest["vendors"]:
        matches = [
            record for record in lineage_records
            if record["resolved_ref"] == vendor.get("ref")
            and record["cve"] == cve
        ]
        if len(matches) != 1:
            raise ValueError(
                f"scored vendor provenance join failed: {vendor['id']} "
                f"({cve}, ref={vendor.get('ref')}); matches={len(matches)}"
            )
        lineage = matches[0]
        candidate = candidates.get(lineage["candidate_id"])
        if candidate is None:
            raise ValueError(
                f"candidate provenance missing: {lineage['candidate_id']}"
            )
        if vendor["id"] != lineage["target_id"]:
            raise ValueError(
                f"joined target id mismatch: {vendor['id']} != "
                f"{lineage['target_id']}"
            )
        report_target = report_targets.get(vendor["id"])
        if report_target is None:
            raise ValueError(f"scored report target missing: {vendor['id']}")

        lineage_status = candidate["repository_lineage"]["status"]
        inclusion_tier = candidate["inclusion"]["status"]
        if lineage_status == "rejected" or inclusion_tier == "rejected":
            raise ValueError(
                f"eligibility-rejected candidate entered scored cohort: "
                f"{candidate['id']}"
            )
        if inclusion_tier not in {"core", "appendix"}:
            raise ValueError(
                f"invalid scored inclusion tier for {candidate['id']}: "
                f"{inclusion_tier}"
            )

        reviewed = candidate.get("target_lineage", {}).get(cve, {})
        reviewed_relationship = reviewed.get("relationship")
        stratum = derive_stratum(
            lineage["auto_relationship"],
            reviewed_relationship,
            function_found=lineage.get("function_found", True),
        )
        manual_state = vendor.get("ground_truth")
        reviewed_state = reviewed.get("manual_patch_state")
        if manual_state not in MANUAL_STATES:
            raise ValueError(
                f"scored vendor has invalid ground truth: {vendor['id']}"
            )
        # Candidate-level review describes its resolved_sha snapshot. Temporal
        # pre/fix records can share that candidate_id while carrying their own
        # authoritative manifest ground truth.
        if (reviewed_state
                and vendor.get("ref") == candidate.get("resolved_sha")
                and reviewed_state != manual_state):
            raise ValueError(
                f"ground-truth disagreement for {vendor['id']} {cve}: "
                f"manifest={manual_state}, candidate={reviewed_state}"
            )

        joined.append({
            "target_id": lineage["target_id"],
            "candidate_id": lineage["candidate_id"],
            "repo_slug": candidate["repo_slug"],
            "ref": vendor["ref"],
            "cve": cve,
            "function": manifest["patch"]["function"],
            "repository_eligibility_class": (
                f"{candidate['repository_kind']}:{lineage_status}"
            ),
            "repository_kind": candidate["repository_kind"],
            "repository_lineage_status": lineage_status,
            "auto_relationship": lineage["auto_relationship"],
            "normalized_text_hash": lineage.get("normalized_text_hash"),
            "stratum": stratum,
            "manual_patch_state": manual_state,
            "verdict": report_target.verdict,
            "confidence": report_target.confidence,
            "outcome": classify_outcome(manual_state, report_target.verdict),
            # Deliberately simple and documented: the sole candidate carrying
            # operational_relevance (worproject) is live; all others standard.
            "operational_class": (
                "live" if candidate.get("operational_relevance") else "standard"
            ),
            "inclusion_tier": inclusion_tier,
        })
    return joined


def time_analyzer(path: str, repeats: int) -> dict:
    """In-process analyzer compute time (read fixtures + parse + classify)."""
    samples = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        run_manifest(path)
        samples.append((time.perf_counter() - t0) * 1000.0)
    return {
        "repeats": repeats,
        "median_ms": round(statistics.median(samples), 2),
        "min_ms": round(min(samples), 2),
        "max_ms": round(max(samples), 2),
    }


def time_cli_wallclock(path: str) -> dict:
    """End-to-end CLI wall-clock: includes uv launch + interpreter + imports."""
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["uv", "run", "tianoshield-propagate", "run", path, "--no-color"],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    return {
        "wall_clock_s": round(time.perf_counter() - t0, 3),
        "exit_code": proc.returncode,
    }


def write_artifacts(report, slug: str, art_dir: Path) -> list[Path]:
    """Write internal + public-safe artifacts exactly as the CLI would."""
    written: list[Path] = []

    def emit(name: str, text: str) -> None:
        p = art_dir / name
        p.write_text(text)
        written.append(p)

    # Internal (full provenance: relative local paths, fixture columns).
    emit(f"{slug}.json", reports_to_json([report]))
    emit(f"{slug}.md", render_markdown([report], public_safe=False))
    emit(f"{slug}.advisory.md", render_advisories([report], public_safe=False))
    emit(f"{slug}.table.txt", render_table(report, color=False, public_safe=False))

    # Public-safe: sanitize first (mirrors cli._run), then render public-safe.
    safe = sanitize_report(report)
    emit(f"{slug}.public-safe.json", reports_to_json([safe]))
    emit(f"{slug}.public-safe.md", render_markdown([safe], public_safe=True))
    emit(f"{slug}.public-safe.advisory.md",
         render_advisories([safe], public_safe=True))
    emit(f"{slug}.public-safe.table.txt",
         render_table(safe, color=False, public_safe=True))
    return written


def scan_leaks(files: list[Path]) -> list[dict]:
    hits = []
    rx = re.compile("|".join(LEAK_PATTERNS))
    for f in files:
        for i, line in enumerate(f.read_text().splitlines(), 1):
            if rx.search(line):
                try:
                    display_path = str(f.relative_to(REPO_ROOT))
                except ValueError:
                    # Temp-directory dry runs must not copy their absolute
                    # output path into machine-readable leak results.
                    display_path = f.name
                hits.append({"file": display_path,
                             "line": i, "text": line.strip()[:200]})
    return hits


def check_public_safe_nulled(art_dir: Path) -> list[dict]:
    """Confirm every *.public-safe.json nulled the scaffolding fields."""
    problems = []
    for f in sorted(art_dir.glob("*.public-safe.json")):
        data = json.loads(f.read_text())[0]
        for key in ("manifest_path", "upstream_pre", "upstream_post"):
            if data["inputs"].get(key) is not None:
                problems.append({"file": f.name, "field": f"inputs.{key}",
                                 "value": data["inputs"][key]})
        for t in data["targets"]:
            for k in ("semantic_case", "expected_verdict",
                      "matches_expectation", "local_path"):
                if t.get(k) is not None:
                    problems.append({"file": f.name,
                                     "field": f"targets[{t['id']}].{k}",
                                     "value": t[k]})
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path,
                    default=REPO_ROOT / "experiments" / "reruns"
                    / "2026-06-30-patch-propagation-rerun")
    ap.add_argument("--repeats", type=int, default=11,
                    help="in-process analyzer timing samples (median reported)")
    ap.add_argument("--skip-cli-timing", action="store_true",
                    help="skip end-to-end uv-run wall-clock subprocess timing")
    ap.add_argument("--deterministic", action="store_true",
                    help="omit timestamps and timing measurements from "
                         "results.json/RESULTS.md/leak-scan.txt so reruns at "
                         "one commit are byte-identical; timing is still "
                         "measured and written to the separate, documented-"
                         "volatile timing.json (CLI exit-code verification "
                         "is unaffected)")
    args = ap.parse_args()

    art_dir = args.out / "artifacts"
    art_dir.mkdir(parents=True, exist_ok=True)

    lineage_records, candidates = load_provenance()
    results = []
    scored_targets: list[dict] = []
    all_written: list[Path] = []
    for path_str, slug, family, kind, scored in MANIFESTS:
        # Relative path (cwd == REPO_ROOT) => portable inputs.manifest_path.
        report = run_manifest(
            path_str,
            run_id=(f"deterministic-{slug}" if args.deterministic else None),
            generated_at=(DETERMINISTIC_GENERATED_AT
                          if args.deterministic else None),
        )
        written = write_artifacts(report, slug, art_dir)
        all_written += written

        targets = []
        for t in report.targets:
            targets.append({
                "id": t.id,
                "verdict": t.verdict,
                "expected_verdict": t.expected_verdict,
                "matches_expectation": t.matches_expectation,
                "analyzer": t.chosen_analyzer,
                "confidence": t.confidence,
                "repo": t.repo,
                "ref": t.ref,
                "source_path": t.source_path,
                "semantic_case": t.semantic_case,
                "evidence": "; ".join(t.evidence[:1]) if t.evidence else "",
            })
        declared = [t for t in report.targets
                    if t.expected_verdict is not None]
        exit_code = (1 if any(not t.matches_expectation for t in declared)
                     else 0)
        results.append({
            "manifest": path_str,
            "slug": slug,
            "family": family,
            "kind": kind,
            "scored": scored,
            "patch_id": report.patch.id,
            "function": report.patch.function,
            "upstream_pre_commit": report.patch.upstream_pre_commit,
            "upstream_post_commit": report.patch.upstream_post_commit,
            "targets": targets,
            "summary": dict(report.summary),
            "declared_expectations": len(declared),
            "expectations_met": sum(1 for t in declared
                                    if t.matches_expectation),
            "expected_exit_code": exit_code,
            "analyzer_timing": time_analyzer(path_str, args.repeats),
            "cli_timing": (None if args.skip_cli_timing
                           else time_cli_wallclock(path_str)),
        })
        if scored:
            scored_targets.extend(join_scored_targets(
                report, path_str, lineage_records, candidates
            ))
        print(f"[ok] {slug}: "
              f"{', '.join(f'{t.verdict}' for t in report.targets)} "
              f"(expect-met {results[-1]['expectations_met']}/"
              f"{results[-1]['declared_expectations']})")

    leaks = scan_leaks(all_written)
    nulled = check_public_safe_nulled(art_dir)
    expectation_failures = [
        r["slug"] for r in results
        if r["expectations_met"] != r["declared_expectations"]
    ]
    cli_exit_mismatches = [
        {"slug": r["slug"], "expected": r["expected_exit_code"],
         "actual": r["cli_timing"]["exit_code"]}
        for r in results
        if r["cli_timing"]
        and r["cli_timing"]["exit_code"] != r["expected_exit_code"]
    ]

    repo_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT,
        capture_output=True, text=True).stdout.strip()
    if args.deterministic:
        # Move every timing measurement (and the timestamp) into the
        # separate, documented-volatile timing.json so the scientific
        # artifacts are byte-identical across reruns at one commit. Timing
        # functionality is preserved, just reported separately.
        timing_payload = {
            "generated_at": utc_now(),
            "repo_commit": repo_commit,
            "note": ("volatile companion artifact to a --deterministic run; "
                     "excluded from reproducibility comparison"),
            "timings": {},
        }
        for r in results:
            timing_payload["timings"][r["slug"]] = {
                "analyzer_timing": r["analyzer_timing"],
                "cli_wall_clock_s": (r["cli_timing"] or {}).get("wall_clock_s"),
            }
            r["analyzer_timing"] = None
            if r["cli_timing"] is not None:
                r["cli_timing"] = {"exit_code": r["cli_timing"]["exit_code"]}
        (args.out / "timing.json").write_text(
            json.dumps(timing_payload, indent=2))

    payload = {
        "mode": "deterministic" if args.deterministic else "benchmark-timing",
        **({} if args.deterministic else {"generated_at": utc_now()}),
        "repo_commit": repo_commit,
        "manifest_count": len(results),
        "results": results,
        "scored_targets": scored_targets,
        "benchmark_metrics": compute_benchmark_metrics(scored_targets),
        "public_safe_check": {
            "artifacts_scanned": len(all_written),
            "leak_hits": leaks,
            "public_safe_nulled_problems": nulled,
        },
        "verification": {
            "expectation_failures": expectation_failures,
            "cli_exit_mismatches": cli_exit_mismatches,
        },
    }
    (args.out / "results.json").write_text(json.dumps(payload, indent=2))
    (args.out / "RESULTS.md").write_text(render_results_md(payload))
    (args.out / "leak-scan.txt").write_text(render_leak_txt(payload))

    print(f"\nArtifacts: {art_dir}")
    print(f"Leak hits in artifacts: {len(leaks)}")
    print(f"Public-safe nulling problems: {len(nulled)}")
    print(f"Expectation failures: {len(expectation_failures)}")
    print(f"CLI exit-code mismatches: {len(cli_exit_mismatches)}")
    problems = (len(leaks) + len(nulled) + len(expectation_failures)
                + len(cli_exit_mismatches))
    if problems:
        print(f"FAILED: {problems} verification problem(s)", file=sys.stderr)
    return 1 if problems else 0


def render_results_md(payload: dict) -> str:
    if "generated_at" in payload:
        provenance = (f"_Generated {payload['generated_at']} at commit "
                      f"`{payload['repo_commit'][:12]}`._")
    else:
        provenance = (f"_Deterministic replay at commit "
                      f"`{payload['repo_commit'][:12]}`; timestamps and "
                      "timing measurements live in the volatile companion "
                      "`timing.json`._")
    o = ["# Patch-propagation rerun — results table", "",
         provenance, "",
         "Analyzer time = in-process compute on prepared inputs "
         "(read+parse+classify), median of repeated samples. "
         "CLI wall-clock = end-to-end `uv run tianoshield-propagate ...`, "
         "dominated by interpreter/import startup, **not** analysis. "
         "Target discovery/extraction time is **not** included (done once "
         "during fixture prep; see provenance notes).", "",
         "| Patch / advisory | Function | Target (repo@ref or id) | Target type "
         "| Expected | Actual | OK | Analyzer | Conf | Evidence | "
         "Analyzer ms (median) | CLI wall-clock s |",
         "|---|---|---|---|---|---|---|---|---|---|--:|--:|"]
    for r in payload["results"]:
        ams = (r["analyzer_timing"]["median_ms"]
               if r["analyzer_timing"] else "—")
        cli = (r["cli_timing"].get("wall_clock_s", "—")
               if r["cli_timing"] else "—")
        for j, t in enumerate(r["targets"]):
            if t["repo"] and t["ref"]:
                # Preserve a trailing `^` (parent marker) so parent/post refs
                # that share a short prefix stay visually distinct.
                short = t["ref"][:12] + ("^" if t["ref"].endswith("^") else "")
                ident = f"{t['repo'].removeprefix('https://github.com/')}@{short}"
            else:
                ident = t["id"]
            exp = t["expected_verdict"] or "—"
            ok = ("—" if t["matches_expectation"] is None
                  else ("✅" if t["matches_expectation"] else "❌"))
            # collapse repeated per-manifest cells to first row
            patch_c = r["patch_id"] if j == 0 else ""
            fn_c = r["function"] if j == 0 else ""
            kind_c = t["semantic_case"] or r["kind"]
            ams_c = ams if j == 0 else ""
            cli_c = cli if j == 0 else ""
            o.append(
                f"| {patch_c} | {fn_c} | `{ident}` | {kind_c} | {exp} "
                f"| **{t['verdict']}** | {ok} | {t['analyzer']} | "
                f"{t['confidence']} | {t['evidence']} | {ams_c} | {cli_c} |")

    metrics = payload["benchmark_metrics"]

    def metric_text(name: str) -> str:
        metric = metrics[name]
        rate = "—" if metric["rate"] is None else f"{metric['rate']:.1%}"
        return f"{metric['count']}/{metric['total']} ({rate})"

    backports = metrics["independent_backport_temporal_sequences"]
    dependence = metrics["dependence_and_cluster_structure"]

    def rate_text(metric: dict) -> str:
        rate = "—" if metric["rate"] is None else f"{metric['rate']:.1%}"
        return f"{metric['count']}/{metric['total']} ({rate})"

    o += [
        "",
        "## Stratified authentic-downstream benchmark metrics",
        "",
        "Only the two authentic downstream benchmark manifests are scored. "
        "Eligibility-rejected and function-absent targets are excluded from "
        "classifier denominators. `UNCERTAIN` is an abstention and is not "
        "assigned to either patch-state class. Operational class uses a "
        "simple mapping: worproject (which carries operational-relevance "
        "provenance) is `live`; all other included candidates are `standard`.",
        "",
        "Strata come from the automatic lineage audit, which shares its "
        "parsing/normalization code with the classifier. The exact/AST "
        "recognition rates below are therefore mechanical characterization "
        "(self-consistency) results, not independent validation of "
        "generalized accuracy; independent evidence is the human review "
        "ledger and the pinned source-blob verification. The cohort is "
        "purposive and stratum-filling, not a representative random sample, "
        "and several rows share identical function content or come from one "
        "repository lineage (see the dependence/cluster view below), so "
        "row-level rates must not be read as 20 independent observations "
        "(the cluster view describes dependence structure, not a "
        "statistical effective sample size).",
        "",
        f"- Exact/AST pre recognition (mechanical characterization): "
        f"{metric_text('exact_or_ast_pre_recognition')}",
        f"- Exact/AST post recognition (mechanical characterization): "
        f"{metric_text('exact_or_ast_post_recognition')}",
        f"- Independent-backport temporal sequence correctly ordered: "
        f"{rate_text(backports['sequences_correctly_ordered'])} sequence(s)",
        f"- Backport-sequence snapshot classifications correct: "
        f"{rate_text(backports['snapshot_classifications_correct'])} "
        "snapshots (correlated observations of one backport event, not "
        "independent backports)",
        f"- Fix-event recognition (pre → VULNERABLE, fix → ALREADY_PATCHED): "
        f"{rate_text(backports['fix_event_recognition'])} event(s)",
        f"- Divergent-patched recognition: "
        f"{metric_text('divergent_patched_recognition')} "
        "(reported limitation; abstention is not a regression failure)",
        f"- Abstention: {metric_text('abstention')}",
        f"- Confidently wrong: {metrics['confidently_wrong']}",
        "",
        "### Dependence and cluster structure "
        "(content/repository correlation)",
        "",
        f"- Raw scored target rows: {dependence['raw_target_count']}",
        f"- Unique normalized function contents: "
        f"{dependence['unique_content_count']} "
        f"({', '.join(f'{cve}: {count}' for cve, count in sorted(dependence['unique_content_by_cve'].items()))})",
        f"- Distinct repositories: {dependence['distinct_repository_count']}",
        f"- Duplicated-content clusters: "
        f"{len(dependence['duplicated_content_clusters'])}",
    ]
    for cluster, target_ids in sorted(
        dependence["duplicated_content_clusters"].items()
    ):
        o.append(f"  - `{cluster}`: {', '.join(f'`{t}`' for t in target_ids)}")
    for sequence, target_ids in sorted(
        dependence["temporal_lineage_clusters"].items()
    ):
        o.append(
            f"- Temporal lineage cluster `{sequence}`: "
            f"{', '.join(f'`{t}`' for t in target_ids)}"
        )
    o += [
        "",
        f"- {dependence['sampling_note']}",
        "",
        "### Per-scored-target results",
        "",
        "| target_id | repo_slug | cve | stratum | manual_patch_state | "
        "verdict | confidence | outcome | tier |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for target in payload["scored_targets"]:
        o.append(
            f"| `{target['target_id']}` | `{target['repo_slug']}` | "
            f"{target['cve']} | {target['stratum']} | "
            f"{target['manual_patch_state']} | **{target['verdict']}** | "
            f"{target['confidence']} | {target['outcome']} | "
            f"{target['inclusion_tier']} |"
        )

    o += ["", "## Per-manifest summary", ""]
    for r in payload["results"]:
        summ = ", ".join(f"{n} {k}" for k, v in r["summary"].items()
                         for n in [v] if v)
        o.append(f"- **{r['family']}** — `{r['manifest']}` — {summ}; "
                 f"expectations met {r['expectations_met']}/"
                 f"{r['declared_expectations']} "
                 f"(expected exit {r['expected_exit_code']}).")
    pc = payload["public_safe_check"]
    o += ["", "## Public-safe check", "",
          f"- Artifacts scanned: {pc['artifacts_scanned']}",
          f"- Leak hits (abs paths / identifiers / scratch): "
          f"{len(pc['leak_hits'])}",
          f"- Public-safe nulling problems: "
          f"{len(pc['public_safe_nulled_problems'])}"]
    if pc["leak_hits"]:
        o.append("")
        for h in pc["leak_hits"]:
            o.append(f"  - `{h['file']}:{h['line']}` — {h['text']}")
    return "\n".join(o) + "\n"


def render_leak_txt(payload: dict) -> str:
    pc = payload["public_safe_check"]
    stamp = payload.get("generated_at", "deterministic mode (no timestamp)")
    o = [f"Public-safe / leakage scan — {stamp}",
         f"Artifacts scanned: {pc['artifacts_scanned']}",
         f"Leak pattern hits: {len(pc['leak_hits'])}",
         f"Public-safe nulling problems: "
         f"{len(pc['public_safe_nulled_problems'])}",
         f"Patterns: {LEAK_PATTERNS}", ""]
    if pc["leak_hits"]:
        o.append("LEAK HITS:")
        for h in pc["leak_hits"]:
            o.append(f"  {h['file']}:{h['line']}: {h['text']}")
    else:
        o.append("No leak-pattern hits in any artifact.")
    o.append("")
    if pc["public_safe_nulled_problems"]:
        o.append("PUBLIC-SAFE NULLING PROBLEMS:")
        for p in pc["public_safe_nulled_problems"]:
            o.append(f"  {p['file']}: {p['field']} = {p['value']!r}")
    else:
        o.append("All *.public-safe.json nulled the scaffolding fields "
                 f"({', '.join(SCAFFOLD_KEYS)}).")
    return "\n".join(o) + "\n"


if __name__ == "__main__":
    sys.exit(main())
