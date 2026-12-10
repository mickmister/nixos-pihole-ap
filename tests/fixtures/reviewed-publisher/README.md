# Reviewed publisher source fixture (not remote activation)

These four byte-for-byte source files are the dedicated `../gh-agentic-workflows`
working tree reviewed by the evidence correction lane. They are vendored solely
for reproducible cross-repository integration tests in this repository's CI;
there is no sibling checkout assumption or network dependency.

`source.json` records upstream URL, exact base commit
`de1e89a97880183d10c09fc616c8b6bb38a80abe`, base and reviewed SHA256s.
`reviewed.patch` reproduces every change from those pinned base files, including
the previously untracked uploader (not omitted by ordinary `git diff`). Only
private-observability.py, its project-cache.py import, the fixed uploader and the
Node wrapper are included. No dependency tree, secrets or unrelated source.

Run `python3 tools/guest-evidence/verify-publisher-source.py` offline to verify
all hashes (also verified on every integration publisher import). With an existing
upstream Git checkout, pass its path to additionally reconstruct the exact files
from `git show BASE:path` plus `git apply` in a disposable directory. This reads,
never modifies, upstream. Reconstruction was executed successfully locally.

This is explicitly a **reviewed source snapshot**, not a published action or
proof that any remote action pin or deployed consumer has activated it. Authorized
publication, nested consumer repins, deployed instrumentation dependencies and
actual pre/post runner activation remain separate acceptance gates.
