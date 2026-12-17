# Source and patches

Upstream: hostinger/fireactions v2.2.2 commit
`c275dc49d283bd4c322f967ddd87e86c21bf0a28`, Apache-2.0 (LICENSE copied here).
The package fetches that public commit by fixed recursive hash; no sibling
checkout, unpublished remote, install.sh, or local archive is needed.

`repository-registration.patch` is the **complete, byte-for-byte** `git diff
--binary c275dc49d283bd4c322f967ddd87e86c21bf0a28
c311f1e4ebf9d5d3a3221a4d1e7c61129b22ee73` from the reviewed local FireActions
history. It preserves the existing registration implementation and tests; it
adds no alternative registration path. Original author: mickmister, commit
subject `feat: support repository-scoped GitHub runners`. SHA256:
`8f549b775420498c7beba8f0779290bc9c1964a795987edefe3c7203362f0bec`.

`bounded-mmds-test.patch` is a separately maintained **test-only** downstream
change: the negative MMDS test gets a 100ms HTTP-client timeout instead of waiting
indefinitely for a real link-local endpoint. Upstream retry behavior still runs;
all packages/tests run, with a two-minute per-package timeout. Production source
matches c311f1e exactly. Build metadata uses that source commit, the downstream
package version, and a constant timestamp, not the build machine's clock.
