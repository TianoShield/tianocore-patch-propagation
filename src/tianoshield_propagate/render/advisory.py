"""Advisory artifact renderer: maintainer-facing Markdown generated from the
structured report.

Follows the TianoShield advisory comment contract
(config-files/tianoshield-ai-action-policy.yaml): required sections are
Summary, Evidence, Confidence, Recommended human action, and Limitations and
uncertainty; required labels are `advisory_only` and `human_review_required`.

The renderer never claims exploitability, maintainer acceptance, patch
correctness, or completed notification — verdicts are tool-side
classifications of prepared inputs, packaged for a human decision.
"""

from __future__ import annotations

from tianoshield_propagate.models import (
    ALREADY_PATCHED,
    NOT_APPLICABLE,
    UNCERTAIN,
    VULNERABLE,
    RunReport,
    TargetVerdict,
)
from tianoshield_propagate.render.markdown import ICON, target_label

MAINTAINER_MEANING = {
    VULNERABLE: (
        "Target appears to match the vulnerable/pre-patch form; review and "
        "consider propagation/backport."
    ),
    ALREADY_PATCHED: (
        "Target appears to match the patched/post-patch form; verify "
        "branch/release metadata."
    ),
    NOT_APPLICABLE: (
        "Affected function was absent from the provided prepared target file; "
        "verify repository search scope before concluding it is out of scope."
    ),
    UNCERTAIN: (
        "Tool could not classify confidently; requires human review or a "
        "stronger analyzer."
    ),
}


def _evidence_cell(t: TargetVerdict) -> str:
    return "; ".join(t.evidence[:1]) if t.evidence else "—"


def render_advisory(report: RunReport, public_safe: bool = False) -> str:
    out: list[str] = []
    p = report.patch

    out.append("# TianoShield propagation advisory")
    out.append("")
    out.append("**Labels:** `advisory_only`, `human_review_required`")
    out.append("**Mode:** advisory only — no patch was submitted and no external notification was sent.")
    advisory_ids = f" ({', '.join(p.advisory_ids)})" if p.advisory_ids else ""
    out.append(f"**Patch/advisory:** `{p.id}`{advisory_ids}")
    affected = f"`{p.function}`" + (f" in `{p.file}`" if p.file else "")
    out.append(f"**Affected function:** {affected}")
    upstream_bits = []
    if p.upstream_pre_commit:
        upstream_bits.append(f"pre `{p.upstream_pre_commit}`")
    if p.upstream_post_commit:
        upstream_bits.append(f"post `{p.upstream_post_commit}`")
    if p.upstream_pr:
        upstream_bits.append(f"<{p.upstream_pr}>")
    if upstream_bits:
        out.append(f"**Upstream reference:** {' → '.join(upstream_bits[:2])}"
                   + (f" {upstream_bits[2]}" if len(upstream_bits) > 2 else ""))
    out.append(f"**Generated from:** run `{report.run_id}` at {report.generated_at}")
    out.append("")

    out.append("## Summary")
    out.append("")
    out.append("| Verdict | Count | Maintainer meaning |")
    out.append("|---|---:|---|")
    for verdict in (VULNERABLE, ALREADY_PATCHED, NOT_APPLICABLE, UNCERTAIN):
        count = report.summary.get(verdict, 0)
        out.append(f"| {ICON[verdict]} `{verdict}` | {count} | {MAINTAINER_MEANING[verdict]} |")
    out.append("")

    out.append("## Evidence")
    out.append("")
    if public_safe:
        out.append("| Target | Source path | Verdict | Confidence | Analyzer | Evidence | Recommended human action |")
        out.append("|---|---|---|---|---|---|---|")
        for t in report.targets:
            out.append(
                f"| {target_label(t, public_safe=True)} | `{t.source_path or '—'}` "
                f"| {ICON.get(t.verdict, '')} `{t.verdict}` | {t.confidence} "
                f"| `{t.chosen_analyzer}` | {_evidence_cell(t)} | {t.recommended_human_action} |"
            )
    else:
        out.append("| Target | Path | Semantic case | Verdict | Expected | Confidence | Analyzer | Evidence | Recommended human action |")
        out.append("|---|---|---|---|---|---|---|---|---|")
        for t in report.targets:
            out.append(
                f"| `{t.id}` | `{t.local_path or '—'}` | {t.semantic_case or '—'} "
                f"| {ICON.get(t.verdict, '')} `{t.verdict}` | {t.expected_verdict or '—'} "
                f"| {t.confidence} | `{t.chosen_analyzer}` | {_evidence_cell(t)} "
                f"| {t.recommended_human_action} |"
            )
    out.append("")

    out.append("## Confidence")
    out.append("")
    out.append("- Confidence values describe matcher evidence on the prepared file only; "
               "they do not express confidence in exploitability, severity, patch "
               "correctness, repository-wide applicability, or release obligation.")
    out.append("- `text` verdicts are based on comment/whitespace-normalized text and "
               "function-presence matching.")
    out.append("- `tree-sitter` verdicts are based on identifier-normalized AST matching "
               "and may still miss semantic equivalence.")
    out.append("")

    out.append("## Recommended human action")
    out.append("")
    if report.summary.get(VULNERABLE):
        out.append("- **Vulnerable targets:** maintainer review requested to confirm support "
                   "scope and whether to propagate/backport the upstream fix.")
    if report.summary.get(ALREADY_PATCHED):
        out.append("- **Already patched targets:** confirm metadata/release notes/advisory "
                   "references are complete.")
    if report.summary.get(NOT_APPLICABLE):
        out.append("- **Not-applicable targets:** confirm that the prepared file and repository "
                   "search scope were complete before closing the target.")
    if report.summary.get(UNCERTAIN):
        out.append("- **Uncertain targets:** manual code review required; consider semantic "
                   "escalation only if this blocks a real downstream decision.")
    out.append("")
    out.append("Human review checklist:")
    out.append("")
    out.append("- [ ] Confirm the target list is complete for the supported branches/forks.")
    out.append("- [ ] Review all `VULNERABLE` and `UNCERTAIN` rows manually.")
    out.append("- [ ] Decide whether a patch/backport is needed.")
    out.append("- [ ] Decide whether advisory metadata/release notes need updates.")
    out.append("- [ ] Approve or reject any public posting of this artifact.")
    out.append("")

    out.append("## Limitations and uncertainty")
    out.append("")
    for limitation in report.limitations:
        out.append(f"- {limitation}")
    out.append("- `UNCERTAIN` should not be treated as safe; it means the current analyzer "
               "path needs maintainer review.")
    out.append("- `NOT_APPLICABLE` is file-scoped in this engine: the affected function was "
               "absent from the provided prepared target file. Repository-wide absence "
               "requires separate, recorded discovery evidence.")
    out.append("- This artifact does not decide embargo handling, downstream notification, "
               "disclosure channel, or patch acceptance, and does not claim maintainer "
               "acceptance or patch correctness.")
    return "\n".join(out)


def render_advisories(reports: list[RunReport], public_safe: bool = False) -> str:
    return "\n\n---\n\n".join(render_advisory(r, public_safe=public_safe) for r in reports)
