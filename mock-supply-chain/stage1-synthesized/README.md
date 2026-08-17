# Stage 1 — Synthesized vendor variants

Stage 1 holds **synthesized** vendor variants of the CVE-2024-38797 pre-patch
source. Each vendor is still vulnerable — they differ from the upstream pre-patch
source only in semantically-irrelevant ways. They exercise SPIDER's semantic
matching strength.

| Vendor                  | Semantic case      | Expected verdict |
|-------------------------|--------------------|------------------|
| `verbatim-vulnerable`   | byte-identical copy| VULNERABLE       |
| `renamed-vulnerable`    | renamed locals     | VULNERABLE       |
| `reordered-vulnerable`  | reordered decls    | VULNERABLE       |

The upstream pre/post pair is shared with `../stage1.5-edk2-backport/upstream/`.
