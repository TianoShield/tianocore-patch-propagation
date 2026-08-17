# Time-boxed downstream candidate search

Date: 2026-07-09

Purpose: look for additional authentic, non-tautological downstream cases for
the two current seed functions without network access or modifying any source
repository. A strong candidate would be an independently maintained EDK II
tree containing one of the functions at a useful historical or current ref,
with content that is not merely the exact upstream fix commit replayed through
a mirror.

## Search scope and method

The search inspected the repositories already present under the local `Repos`
tree. It excluded this repository's prepared fixtures and generated rerun
artifacts. The following checks were used:

```bash
rg -l --hidden --glob '!**/.git/**' \
  'PxeBcHandleDhcp6Offer|HashPeImageByType' <repos-root>

find <repos-root> -type f \
  \( -name PxeBcDhcp6.c -o -name DxeImageVerificationLib.c \)

git grep -n -e PxeBcHandleDhcp6Offer -e HashPeImageByType HEAD -- '*.[ch]'
git ls-tree -r --name-only HEAD | \
  rg 'PxeBcDhcp6\.c|DxeImageVerificationLib\.c|SecurityPkg|NetworkPkg'
```

`git grep` and `git ls-tree` were used for the two external-fork clones because
their blob-filtered/dehydrated worktrees contain many apparent deletions. No
checkout, reset, fetch, or other mutation was performed.

## Repositories observed

| Repository | Ref/history available locally | Result |
|---|---|---|
| `tianocore/edk2` | shallow clone at `f3d49c80246dc2923bdbb49ba3cd46c747660f5c`; one commit and no tags | Both functions and source files exist at `HEAD`, but this is the upstream project and the one-commit clone cannot supply a historical downstream propagation case. |
| `coreboot/coreboot` | full object history; checked commit remains `515ca3fe62` from the earlier discovery record | Neither function nor target path was present in `HEAD` according to `git grep`/`git ls-tree`. This remains discovery-negative, not a positive propagation case. |
| `tianocore/edk2-platforms` | full object history; checked commit `b9567939db6e09d1eba67ef9f767184820f6470b` | Neither function nor target path was present in `HEAD` according to `git grep`/`git ls-tree`. This remains discovery-negative, not a positive propagation case. |

The repository-wide text/path scan found no additional source copies outside
the upstream `edk2` clone. Other matches were documentation, configuration
handoff fixtures, paper sources, or this project's prepared artifacts.

## Outcome

No new strong downstream candidate was added. The negative result is useful:
the local repository inventory cannot support another independent propagation
claim without either acquiring additional public downstream trees/refs or
obtaining a less shallow history for a known fork. Re-labeling the upstream
`edk2` checkout as downstream, or turning another absence stub into a positive
case, would inflate the dataset without adding evidence.

The two existing real-candidate fixtures therefore remain the defensible
positive/boundary cases:

- `kraxel/edk2`: a clean vulnerable/post-fix replay, with the documented caveat
  that the post SHA equals the upstream fix SHA and is not an independent
  backport.
- `microsoft/mu_tiano_plus`: an independently useful divergent boundary case
  that the current analyzer conservatively leaves `UNCERTAIN`.

## Next search, when acquisition is authorized

Prioritize two or three public, independently maintained EDK II distributions
with complete histories. For each candidate, pin immutable refs, record the
remote URL and retrieval time, search the entire tree and history for exact
paths/functions, and retain both positive and negative search commands. Do not
classify a mirror of the upstream fix commit as an independent backport.

## Addendum (2026-07-14): fork-network methodology correction

### Why an upstream commit lookup is tautological for forks

A naive request to
`GET /repos/tianocore/edk2/commits/<SHA>` can resolve a commit that was never
merged upstream. GitHub stores objects from all members of a fork network in a
shared object store, so the upstream repository's commits endpoint can return
HTTP 200 for a downstream-original commit from any fork-network member.
Consequently, "the SHA resolves in upstream" is tautological for repositories
in that fork network. It is not evidence that a commit is upstream, and its
inverse must not be used as evidence that a commit is not upstream.

### Correct repository-history check for fork-network snapshots

Use GitHub's compare endpoint through `gh`:

```bash
gh api repos/tianocore/edk2/compare/master...OWNER:TARGET_SHA
```

Record `status` (`ahead`, `behind`, `diverged`, or `identical`), `ahead_by`,
`behind_by`, and `merge_base_sha`. An `ahead_by` value greater than zero, with
status `ahead` or `diverged`, means the candidate snapshot contains commits
that are not reachable from upstream `master`. An `ahead_by` value of zero
means the snapshot is a pure upstream ancestor and must be rejected with
reason code `PURE_UPSTREAM_ANCESTOR`.

This check establishes repository-history divergence only. It does not show
that the specific target function, CVE-2023-45234/PxeBcHandleDhcp6Offer or
CVE-2024-38797/HashPeImageByType, was modified downstream. Repository-level
divergence must never be reported as target-level novelty or as an
"independent patch."

### Standalone repositories

Repositories that GitHub reports with `fork=false` are outside the upstream
fork network, so the compare operation above is unavailable. For those
repositories, an HTTP 422 response from
`GET /repos/tianocore/edk2/commits/TARGET_SHA` establishes only that the exact
commit SHA is absent from upstream's namespace. It does not prove that the
target code is original, independently authored, or divergent. The tree can
still be an import or rebase of upstream content under new SHAs.

### Mandatory target-level lineage audit

Repository-level eligibility is only stage one. Before making any per-function
claim, stage two must extract the target function from the immutable candidate
commit and compare it with the upstream pre-patch and post-patch functions.
Divergent cases require manual ground-truth review. This target-level lineage
audit is mandatory for both fork-network and standalone candidates.

### Negative control and divergent comparison

The Loongson snapshot
`loongson/edk2@2aff039da7a8443352f572cecb7ec8109455e7d8` demonstrates the
failure of the naive method. The upstream `commits/<SHA>` request resolves it,
but compare reports status `behind`, `ahead_by` 0, `behind_by` 2244, and
`merge_base_sha` equal to the candidate SHA itself. It is a pure upstream
ancestor and is rejected with reason code `PURE_UPSTREAM_ANCESTOR`.

In contrast,
`system76/edk2@d542d4d0b13566f768af450fe2c66f6d812c67fa` reports status
`diverged` and `ahead_by` 113. That is repository-level divergence only; it
does not support a target-level conclusion.

### Frozen evidence, drift, and API failures

Live `ahead_by` and `behind_by` values can change as upstream and fork refs
move. The reduced evidence is frozen with retrieval timestamps in
`experiments/candidate-discovery/2026-07-downstream-candidates/evidence/github-summary.json`.
The anonymous review artifact omits full raw GitHub API responses to minimize
irrelevant third-party personal data. Reduced immutable-ref, blob, hash, and
retrieval provenance is retained in the candidate and verification ledgers.
The records were retrieved on 2026-07-14, with a UTC timestamp in each record.
They were collected by `scripts/collect-downstream-candidate-evidence.py`
against
`experiments/candidate-discovery/2026-07-downstream-candidates/candidates.yaml`.

An API failure is not absence evidence. Any failure other than the expected
standalone-repository HTTP 422 upstream lookup, including HTTP 403 rate
limiting or a network error, yields `EVIDENCE_INCOMPLETE`. It never establishes
eligibility and never shows that a candidate does not exist or is unaffected.

### Candidate-inventory status update

The earlier "no new strong downstream candidate" outcome remains a valid
historical record of the local-only search performed on 2026-07-09. For
candidate-inventory purposes, however, the July 2026 remote search supersedes
that outcome. It recorded:

- Fork-network-eligible snapshots from `worproject/edk2`,
  `timberland-sig/edk2`, `system76/edk2`, and `linuxboot/edk2`.
- Standalone candidates from `Dasharo/edk2`, `acidanthera/audk`,
  `andreiw/MacchiatoBin-edk2`, and `microsoft/mu_basecore`.
- The rejected `loongson/edk2` control described above.

These are repository-level-eligible candidates only, apart from the rejected
control. All eligible candidates remain pending the mandatory target-level
lineage audit. They are not confirmed vulnerable, not confirmed independently
patched, and support no target-level conclusions yet.

**2026-07-15 update:** The target-lineage audit and scored benchmark are complete; see the [benchmark results](../experiments/reruns/2026-07-15-downstream-candidate-benchmark/RESULTS.md).
