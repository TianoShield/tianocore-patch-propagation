"""Structured report serialization. The JSON emitted here is the stable API
(schema/report-v0.2.schema.json); Markdown/advisory renderers consume the
same structures."""

from __future__ import annotations

import json
from dataclasses import asdict, replace
from datetime import datetime, timezone

from tianoshield_propagate.models import ReportInputs, RunReport

SCHEMA_VERSION = "0.2"


def utc_now_iso() -> str:
    """UTC ISO-8601 with Z suffix, e.g. 2026-06-09T23:14:00Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def report_to_dict(report: RunReport) -> dict:
    """Serialize with stable, documented key order."""
    return {
        "schema_version": report.schema_version,
        "run_id": report.run_id,
        "generated_at": report.generated_at,
        "mode": report.mode,
        "patch": asdict(report.patch),
        "inputs": asdict(report.inputs),
        "targets": [asdict(t) for t in report.targets],
        "summary": dict(report.summary),
        "limitations": list(report.limitations),
    }


def sanitize_report(report: RunReport) -> RunReport:
    """Public-safe view: null local path information AND fixture/test
    scaffolding (semantic_case, expected_verdict, matches_expectation) rather
    than omitting the keys, so the result still validates against the v0.2
    schema. Repo/ref/source_path provenance and advisory/PR links are
    preserved."""
    return replace(
        report,
        inputs=ReportInputs(manifest_path=None, upstream_pre=None, upstream_post=None),
        targets=[
            replace(
                t,
                local_path=None,
                semantic_case=None,
                expected_verdict=None,
                matches_expectation=None,
            )
            for t in report.targets
        ],
    )


def reports_to_json(reports: list[RunReport], public_safe: bool = False) -> str:
    if public_safe:
        reports = [sanitize_report(r) for r in reports]
    return json.dumps([report_to_dict(r) for r in reports], indent=2)
