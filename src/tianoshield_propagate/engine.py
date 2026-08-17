"""Orchestration: manifest -> resolver -> analyzers -> classifier -> RunReport."""

from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import Optional

from tianoshield_propagate.analyzers import TextAnalyzer, TreeSitterAnalyzer
from tianoshield_propagate.analyzers.treesitter import ast_hash
from tianoshield_propagate.classifier import classify
from tianoshield_propagate.manifest import ManifestError, read_manifest
from tianoshield_propagate.models import (
    ALREADY_PATCHED,
    NOT_APPLICABLE,
    UNCERTAIN,
    VERDICTS,
    VULNERABLE,
    ReportInputs,
    RunReport,
    TargetVerdict,
)
from tianoshield_propagate.report import utc_now_iso
from tianoshield_propagate.resolver import resolve_prepared_targets

# Verdict-derived defaults; a manifest target may override via
# `recommended_human_action`. Wording follows the TianoShield propagation
# advisory comment template.
DEFAULT_ACTIONS = {
    VULNERABLE: (
        "Confirm affected status; review support scope and whether to "
        "propagate/backport the upstream fix."
    ),
    ALREADY_PATCHED: (
        "Verify branch/release/advisory metadata includes this target if needed."
    ),
    NOT_APPLICABLE: (
        "No patch action suggested for this prepared target file; confirm the "
        "candidate file and repository search scope before closing the target."
    ),
    UNCERTAIN: (
        "Manual review required; consider semantic escalation if this blocks a "
        "real downstream decision."
    ),
}

TARGET_LIMITATIONS = {
    UNCERTAIN: [
        "UNCERTAIN means the analyzers could not classify confidently; it does "
        "not mean the target is safe."
    ],
    NOT_APPLICABLE: [
        "NOT_APPLICABLE means the affected function was absent from the provided "
        "prepared target file. It does not establish repository-wide absence and "
        "does not prove the vulnerability is globally irrelevant."
    ],
}

REPORT_LIMITATIONS = [
    "Tool confidence describes matcher evidence on the prepared file only; it is "
    "not confidence in exploitability, severity, patch correctness, repository-wide "
    "applicability, or release obligation.",
    "Prepared-input analysis only; upstream inputs are extracted shims, not "
    "buildable EDK2 files. Target discovery/setup is measured separately.",
]


def run_manifest(
    manifest_path: Path | str,
    *,
    run_id: Optional[str] = None,
    generated_at: Optional[str] = None,
) -> RunReport:
    manifest_path = Path(manifest_path)
    manifest = read_manifest(manifest_path)
    resolved = resolve_prepared_targets(manifest)

    pre_src = manifest.upstream_pre.read_text()
    post_src = manifest.upstream_post.read_text()
    function = manifest.patch.function

    # Malformed upstream references are input errors (CLI exit 2), not target
    # verdicts: a typo'd patch.function or a wrong prepared shim must fail
    # early instead of producing misleading classifications.
    missing = [
        (label, path)
        for label, path, src in (
            ("pre", manifest.upstream_pre, pre_src),
            ("post", manifest.upstream_post, post_src),
        )
        if ast_hash(src, function) is None
    ]
    if missing:
        details = "; ".join(
            f"upstream {label} input {path} does not contain function `{function}`"
            for label, path in missing
        )
        raise ManifestError(f"{manifest.path}: {details}")

    analyzers = [
        TextAnalyzer(pre_src, post_src, function),
        TreeSitterAnalyzer(pre_src, post_src, function),
    ]

    manifest_dir = manifest.path.resolve().parent
    targets: list[TargetVerdict] = []
    for t in resolved:
        results = [a.analyze(t.file.read_text()) for a in analyzers]
        cls = classify(results)
        spec = t.spec
        expected = spec.expected_verdict
        targets.append(TargetVerdict(
            id=spec.id,
            verdict=cls.verdict,
            confidence=cls.confidence,
            chosen_analyzer=cls.chosen_analyzer,
            evidence=cls.evidence,
            analyzer_results=results,
            repo=spec.repo,
            ref=spec.ref,
            source_path=spec.source_path,
            local_path=os.path.relpath(t.file, manifest_dir),
            semantic_case=spec.semantic_case,
            expected_verdict=expected,
            matches_expectation=(None if expected is None else cls.verdict == expected),
            recommended_human_action=spec.recommended_human_action or DEFAULT_ACTIONS[cls.verdict],
            limitations=list(TARGET_LIMITATIONS.get(cls.verdict, [])),
        ))

    summary = {v: 0 for v in VERDICTS}
    for tv in targets:
        summary[tv.verdict] += 1

    return RunReport(
        run_id=run_id or str(uuid.uuid4()),
        generated_at=generated_at or utc_now_iso(),
        patch=manifest.patch,
        inputs=ReportInputs(
            manifest_path=str(manifest_path),
            upstream_pre=os.path.relpath(manifest.upstream_pre, manifest_dir),
            upstream_post=os.path.relpath(manifest.upstream_post, manifest_dir),
        ),
        targets=targets,
        summary=summary,
        limitations=list(REPORT_LIMITATIONS),
    )
