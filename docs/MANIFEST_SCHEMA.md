# Manifest schema

The manifest is the input contract for `tianoshield-propagate`. It describes
one upstream pre/post patch pair and a list of prepared downstream targets.
The reader (`tianoshield_propagate.manifest.read_manifest`) accepts both the
v0.1 manifests already in `mock-supply-chain/` and the richer v0.2 fields;
unknown fields are ignored, so older manifests keep working unchanged.

## Top-level fields

| Field | Required | Notes |
|---|---|---|
| `schema_version` | no | `0.1` (assumed if absent) or `0.2`. Informational; the reader is dialect-driven, not version-driven. |
| `patch` | yes | Patch/advisory metadata mapping (below). |
| `upstream` or `upstream_ref` | one of | Upstream pre/post inputs (below). |
| `vendors` | yes | Non-empty list of downstream targets (below). |

## `patch`

| Field | Required | Notes |
|---|---|---|
| `id` | yes | Patch identifier, usually CVE/GHSA-derived (e.g. `CVE-2023-45234-stage2-kraxel-edk2`). |
| `function` | yes | Target function name the analyzers look for. |
| `title` | no | Human-readable one-liner. |
| `file` | no | Repo-relative path of the affected file; used as the default `source_path` for vendors that do not declare one. |
| `advisory_ids` | no (v0.2) | List of CVE/GHSA identifiers. |
| `upstream_pre_commit` / `upstream_post_commit` | no | Upstream commit refs the prepared files were extracted from. |
| `upstream_pr` | no (v0.2) | Upstream PR/advisory URL. |

## Upstream inputs (two dialects)

Direct file paths (Stage 1.5 / Stage 2 manifests):

```yaml
upstream:
  pre: upstream/pre/PxeBcDhcp6.c
  post: upstream/post/PxeBcDhcp6.c
```

Shared directory indirection (Stage 1 manifests reuse a Stage 1.5 pair):

```yaml
upstream_ref: ../stage1.5-pixiefail/upstream
```

With `upstream_ref`, the reader picks the first `*.c` file (sorted, excluding
`preprocessed_*`) under `<upstream_ref>/pre/` and `<upstream_ref>/post/`.
All paths are resolved relative to the manifest's directory. Missing files are
a `ManifestError` (CLI exit code 2).

Upstream inputs are **prepared, extracted shims** for static analysis — not
necessarily buildable EDK2 source files.

Likewise, `vendors[].path` identifies one prepared input file; it does not ask
the engine to search `vendors[].repo`. Repository/ref/source metadata is carried
for provenance only in v0.2. Consequently, `NOT_APPLICABLE` means the function
was absent from that prepared file, not that a whole repository search proved
the target unaffected.

## `vendors` (downstream targets)

| Field | Required | Notes |
|---|---|---|
| `id` | yes | Target identifier, unique within the manifest. |
| `path` | yes | Directory relative to the manifest holding the prepared target. The first `*.c` file (sorted, excluding `preprocessed_*`) is analyzed. This is a single-file prepared-input contract, not a repository search. |
| `repo` | no (v0.2) | Source repository URL. Used in public-safe output instead of local paths. |
| `ref` | no (v0.2) | Commit/branch the snapshot was taken at. |
| `source_path` | no (v0.2) | Repo-relative path of the original file. Defaults to `patch.file`. |
| `original_source_url` | no (v0.2) | Direct blob URL the snapshot was retrieved from. |
| `semantic_case` | no | Fixture characterization label (e.g. `renamed-locals`); fixture-only, omitted from public-safe output. |
| `expected_verdict` | no | One of `VULNERABLE`, `ALREADY_PATCHED`, `NOT_APPLICABLE`, `UNCERTAIN`. Declares a fixture expectation: a mismatch makes the CLI exit `1`. `UNCERTAIN` is a valid expected verdict — matching it is a pass. |
| `recommended_human_action` | no (v0.2) | Overrides the verdict-derived default action text in reports. |

## Example (Stage 2, v0.2)

See `mock-supply-chain/stage2-real-candidates/pxe/manifest.yaml` for a fully
populated example, and `mock-supply-chain/stage1.5-pixiefail/manifest.yaml`
for a minimal v0.1-style manifest that still works.

## Compatibility

- v0.1 manifests (no per-vendor repo/ref metadata, no `advisory_ids`) remain
  fully supported; the corresponding report fields are `null`.
- `expected_verdict` and `semantic_case` are fixture/test concepts. Reports
  generated for real maintainer-facing use should not rely on them, and
  public-safe rendering omits them.
