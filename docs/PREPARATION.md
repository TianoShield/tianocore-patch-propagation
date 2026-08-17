# Local repository preparation

`tianoshield-prepare-local` bridges repository discovery and the existing
prepared-file analyzer. It accepts only an existing local Git repository and a
full 40-character commit SHA. It never runs `clone`, `fetch`, `checkout`,
`reset`, or any command that changes the source repository.

The output directory must be outside the source repository and either absent or
empty. Target IDs are restricted to one safe path component. Upstream inputs
must exist as regular files, and the selected target must be a `.c` Git blob;
all of these checks happen before artifact writes.

## Search order

1. Exact `--source-path` in the pinned commit tree. An explicit path that is
   absent at the pinned commit is a hard `SOURCE_PATH_NOT_FOUND` failure,
   recorded in `preparation-failure.json`; it never silently degrades to the
   fuzzier strategies below.
2. Unique basename from `--filename`.
3. Unique C file containing the literal `--function` string.
4. If no current-tree file matches, inspect at most `--history-depth` commits
   (default 20, maximum 200) and record history hits in the failure message.

Filename/function ambiguity is not guessed: preparation stops and asks for an
exact source path. Function-text search is candidate discovery, not proof of a
C function definition; the existing parser validates the named function when
the emitted manifest is analyzed. The function string is always passed to
`git grep` as a literal pattern (`-F -e`), and a `git grep` *error* is reported
as `SEARCH_ERROR` — it is never recorded as evidence of absence.

## Discovery statuses

- `TARGET_FOUND_EXACT_PATH`
- `TARGET_FOUND_FILENAME`
- `TARGET_FOUND_FUNCTION`
- `SOURCE_PATH_NOT_FOUND` (error; explicit `--source-path` absent at the pinned
  commit — no fallback is attempted)
- `AMBIGUOUS_TARGET` (error; provide an exact path)
- `FUNCTION_ABSENT_REPOSITORY_SEARCH` (error after bounded current/history search)
- `SEARCH_ERROR` (error; `git grep` itself failed — distinct from a genuine
  no-match result and never written as a discovery-negative record)
- `REF_INVALID` (error for a mutable, missing, or unexpectedly resolved ref)
- `OUTPUT_INVALID` / `OUTPUT_COLLISION` (unsafe location or existing contents)
- `TARGET_ID_INVALID` / `TARGET_INVALID` (unsafe ID or non-C/non-blob target)
- `INPUT_INVALID` (missing/non-regular upstream input)

Successful runs place these files under `--output`:

```text
manifest.yaml
preparation-lock.json
upstream/pre/<input>
upstream/post/<input>
downstream/<target-id>/<authentic source filename>
```

An ambiguous or discovery-negative run writes `preparation-failure.json` with
the precise status and completed search attempts before exiting with code 2.

The lock records the requested and resolved ref, repository path/optional URL,
`input_kind: authentic`, discovery status, selected repo-relative source path,
SHA-256 of the extracted bytes, extraction method, timestamp, and every search
attempt. The source is read directly from Git with `git show <commit>:<path>`,
so a dirty or dehydrated worktree does not affect the snapshot.

**Privacy note:** `preparation-lock.json` and `preparation-failure.json` embed
the absolute local path of the source repository (`repository.local_path`),
which typically reveals a machine-local home directory. They are internal
provenance records for the operator; do not commit or publish them. Use
`--repo-url` for the shareable identifier and keep locks out of public
artifacts.

Remote acquisition is intentionally outside this command. A future acquisition
layer may clone/fetch into a controlled cache, but it must be explicit and must
pass an immutable local repository/ref pair into this preparer.
