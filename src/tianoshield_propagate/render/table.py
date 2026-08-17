"""ANSI terminal table renderer."""

from __future__ import annotations

from tianoshield_propagate.models import (
    ALREADY_PATCHED,
    NOT_APPLICABLE,
    UNCERTAIN,
    VULNERABLE,
    RunReport,
)
from tianoshield_propagate.render.markdown import public_target_label

ANSI = {
    "reset": "\033[0m", "bold": "\033[1m", "dim": "\033[2m",
    "red": "\033[31m", "green": "\033[32m", "yellow": "\033[33m",
    "blue": "\033[34m", "cyan": "\033[36m", "grey": "\033[90m",
}
VERDICT_COLOR = {
    VULNERABLE: "red", ALREADY_PATCHED: "green",
    NOT_APPLICABLE: "blue", UNCERTAIN: "yellow",
}


def render_table(report: RunReport, color: bool = True, public_safe: bool = False) -> str:
    def c(s: str, name: str) -> str:
        if not color:
            return s
        return f"{ANSI[name]}{s}{ANSI['reset']}"

    out: list[str] = []
    out.append(c(f"\n=== Patch propagation report: {report.patch.id} ({report.patch.function}) ===", "bold"))
    if public_safe:
        out.append(f"  upstream pre : {report.patch.upstream_pre_commit or '(n/a)'}")
        out.append(f"  upstream post: {report.patch.upstream_post_commit or '(n/a)'}")
    else:
        out.append(f"  upstream pre : {report.inputs.upstream_pre or '(suppressed)'}")
        out.append(f"  upstream post: {report.inputs.upstream_post or '(suppressed)'}")
    out.append("")
    if public_safe:
        # No fixture/test scaffolding: public target identity, no semantic
        # case / expectation / fixture-id columns.
        labels = [public_target_label(t) for t in report.targets]
        sources = [t.source_path or "—" for t in report.targets]
        headers = ["target", "source path", "verdict", "analyzer", "conf"]
        widths = [
            max([len("target"), *map(len, labels)]),
            max([len("source path"), *map(len, sources)]),
            16, 12, 6,
        ]
        out.append("  " + "  ".join(h.ljust(w) for h, w in zip(headers, widths)))
        out.append("  " + "  ".join("-" * w for w in widths))
        for label, source, t in zip(labels, sources, report.targets):
            verdict_col = VERDICT_COLOR.get(t.verdict, "yellow")
            row = [
                label.ljust(widths[0]),
                source.ljust(widths[1]),
                c(t.verdict.ljust(widths[2]), verdict_col),
                (t.chosen_analyzer or "").ljust(widths[3]),
                (t.confidence or "").ljust(widths[4]),
            ]
            out.append("  " + "  ".join(row))
        out.append("")
        out.append(c("  Summary: ", "bold") + ", ".join(
            c(f"{n} {k}", VERDICT_COLOR.get(k, "yellow"))
            for k, n in report.summary.items() if n
        ))
        return "\n".join(out)

    headers = ["target", "semantic case", "verdict", "expected", "ok?", "analyzer", "conf"]
    widths = [22, 22, 16, 16, 4, 12, 6]
    out.append("  " + "  ".join(h.ljust(w) for h, w in zip(headers, widths)))
    out.append("  " + "  ".join("-" * w for w in widths))
    for t in report.targets:
        if t.matches_expectation is None:
            ok, ok_col = "—", "grey"
        elif t.matches_expectation:
            ok, ok_col = "✓", "green"
        else:
            ok, ok_col = "✗", "red"
        verdict_col = VERDICT_COLOR.get(t.verdict, "yellow")
        row = [
            t.id.ljust(widths[0]),
            (t.semantic_case or "").ljust(widths[1]),
            c(t.verdict.ljust(widths[2]), verdict_col),
            (t.expected_verdict or "—").ljust(widths[3]),
            c(ok.ljust(widths[4]), ok_col),
            (t.chosen_analyzer or "").ljust(widths[5]),
            (t.confidence or "").ljust(widths[6]),
        ]
        out.append("  " + "  ".join(row))
    out.append("")
    out.append(c("  Summary: ", "bold") + ", ".join(
        c(f"{n} {k}", VERDICT_COLOR.get(k, "yellow"))
        for k, n in report.summary.items() if n
    ))
    declared = [t for t in report.targets if t.matches_expectation is not None]
    if declared:
        all_ok = all(t.matches_expectation for t in declared)
        out.append("  " + (c("ALL EXPECTATIONS MET", "green") if all_ok else c("MISMATCHES PRESENT", "red")))
    return "\n".join(out)
