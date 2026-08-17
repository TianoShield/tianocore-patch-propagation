# Report schema (v0.2)

The JSON report is the tool's stable API: Markdown and advisory artifacts are
rendered from it, and future CI/bot layers consume it. The authoritative
machine-readable definitions are:

- `schema/report-v0.2.schema.json` — validates **one** report object.
- `schema/report-list-v0.2.schema.json` — validates the **top-level array**
  the CLI emits (one report per manifest argument, also for a single
  manifest).

## Top level

| Field | Type | Notes |
|---|---|---|
| `schema_version` | `"0.2"` | |
| `run_id` | string | UUID per run; injectable for deterministic tests. |
| `generated_at` | string | UTC ISO-8601 with `Z` suffix, e.g. `2026-06-09T23:14:00Z`. Never naive/local time. |
| `mode` | `"advisory"` | The tool only produces advisory artifacts. |
| `patch` | object | Patch/advisory metadata from the manifest (`id`, `function` required; `title`, `file`, `advisory_ids`, `upstream_pre_commit`, `upstream_post_commit`, `upstream_pr` optional/nullable). |
| `inputs` | object | `manifest_path`, `upstream_pre`, `upstream_post`. Upstream paths are manifest-relative. **Public-safe output sets these to `null` rather than omitting the keys**, so the same schema validates both modes. |
| `targets` | array | One entry per downstream target (below). |
| `summary` | object | Counts for all four verdicts, zeros included. |
| `limitations` | array of string | Run-level caveats; always includes the tool-confidence and prepared-input statements. |

## Target entry

| Field | Type | Notes |
|---|---|---|
| `id` | string | Target id from the manifest. |
| `verdict` | enum | `VULNERABLE` / `ALREADY_PATCHED` / `NOT_APPLICABLE` / `UNCERTAIN`. |
| `confidence` | enum | `high` / `medium` / `low`. Strength of matcher evidence on the prepared file. It is **not** confidence in exploitability, severity, patch correctness, repository-wide applicability, or release obligation. |
| `chosen_analyzer` | string | Analyzer the verdict came from (`text`, `tree-sitter`, `text+tree-sitter` for agreed absence, `classifier` for aggregation-level outcomes). |
| `evidence` | array of string | Human-readable basis for the verdict. |
| `analyzer_results` | array | **All** analyzer observations, not just the winner: `{analyzer, verdict, confidence, evidence, diagnostics}`. `diagnostics.reason_code`, when present, is a machine-readable analyzer-local explanation such as `NORMALIZED_AST_MATCHES_PRE_PATCH` or `FUNCTION_ABSENT_IN_PREPARED_FILE`; consumers must tolerate additional diagnostics. |
| `repo` / `ref` / `source_path` | string or null | Target provenance from the manifest; preserved in public-safe output. |
| `local_path` | string or null | Manifest-relative path of the analyzed file; `null` in public-safe output. |
| `semantic_case`, `expected_verdict`, `matches_expectation` | nullable | Fixture-only fields. `matches_expectation` is `null` when no expectation was declared. **Public-safe output sets all three to `null`** (keys kept) along with `local_path`. |
| `recommended_human_action` | string | Verdict-derived default, overridable per-target in the manifest. |
| `limitations` | array of string | Target-level caveats (e.g. the `UNCERTAIN`-is-not-safe wording). |

### Scored benchmark harness metadata

The 2026-07-15 scored manifests add a benchmark-only
`vendors[].ground_truth` value (`pre-patch` or `patched-equivalent`). The rerun
harness uses it to emit per-target `scored_targets[]` metadata such as
`stratum`, `manual_patch_state`, `outcome`, and `inclusion_tier`, plus aggregate
`benchmark_metrics`. These fields belong to the harness `results.json`, not the
stable v0.2 CLI report schema.

## Verdict and exit-code semantics

`UNCERTAIN` is a **valid, conservative verdict** meaning "manual review
required" — it is not evidence of safety, is not a failure, and does not affect
the exit code by itself.

`NOT_APPLICABLE` is file-scoped in v0.2: every analyzer agreed that the named
function was absent from the provided prepared target file. The engine does not
perform repository discovery, so this verdict is not evidence that the function
is absent from the whole repository, other refs, generated sources, or related
components. A broader absence claim requires a separate, recorded discovery
procedure.

If high-confidence analyzers ever contradict one another, aggregation returns
`UNCERTAIN` with `chosen_analyzer: classifier`; analyzer ordering does not break
the tie.

| Exit code | Meaning |
|---|---|
| `0` | Run completed; every target with a declared `expected_verdict` matched it (or no expectations were declared). A report full of `UNCERTAIN` verdicts exits `0`. |
| `1` | At least one target with a declared `expected_verdict` produced a different verdict. |
| `2` | Manifest/IO/usage error (`ManifestError` etc.). |

## Migration from v0.1

| v0.1 | v0.2 |
|---|---|
| `patch_id` | `patch.id` |
| `function_name` | `patch.function` |
| `upstream_pre` / `upstream_post` (absolute local paths) | `inputs.upstream_pre` / `inputs.upstream_post` (manifest-relative, nullable) |
| `vendors[]` | `targets[]` |
| `vendors[].analyzer` | `targets[].chosen_analyzer` |
| `vendors[].path` | `targets[].local_path` (plus `repo`/`ref`/`source_path` provenance) |
| `vendors[].matches_expectation` (`true` when no expectation) | `targets[].matches_expectation` (`null` when no expectation) |
| — | `generated_at`, `mode`, `patch.advisory_ids`, `patch.upstream_pr`, `targets[].analyzer_results`, `targets[].recommended_human_action`, `targets[].limitations`, report-level `limitations` |

v0.1 JSON was produced by the pre-packaging `propagate.py` only; no consumers
beyond local notes existed, so no runtime compatibility shim is provided.
