# T02 pinned build foundation

This is a package foundation, **not** a host QCOW2, guest OCI image, running
service, or tested Firecracker/containerd integration. No fake image outputs.
The four original NixOS modules (including Pi) remain exported unchanged.

## Pins / outputs (x86_64-linux)

| Component | Selection |
| --- | --- |
| nixpkgs | nixos-26.11 `4d32be5ef474bfdd57d7074c70e61e1f029b62af`, flake.lock NAR hash |
| Nix in CI | 2.31.2, fixed installer URL and SHA256 |
| FireActions | v2.2.2 `c275dc49d283bd4c322f967ddd87e86c21bf0a28` + exact reviewed c311f1e registration patch |
| Compiler | buildGo126Module, Go 1.26.11 (upstream requires >=1.26.0) |
| Firecracker | 1.18.0 from locked nixpkgs |
| containerd | 1.7.36 official amd64 archive, fixed SHA256; Nix ELF interpreter fixup |
| devmapper tools | lvm2 2.03.41 from locked nixpkgs |
| CNI plugins | 1.10.0 from locked nixpkgs |
| tc-redirect-tap | hostinger fixed commit `02a0fac858ab2e50340c8cbb48a8e988661132e8`, source/vendor hashes |
| guest kernel candidate | Linux 6.1.194, built-in virtio block/net/vsock, IPv4 autoconfig, ext4, BPF; `$out/vmlinux` |

FireActions source/vendor hashes and patch provenance are in
`packages/fireactions/`. All build inputs are public and available without any
workspace sibling. Every upstream Go package's tests run. A separate test-only
patch bounds an otherwise hanging link-local MMDS negative test; none are
excluded. tc-redirect-tap's old module metadata requires an explicit go1.17
language flag for its pinned x/sys dependency; its privileged namespace tests
are not run in the Nix build. It is retained only for the unmodified upstream
CNI path, **not** approval for a shared production bridge. T07 replaces that path.

containerd intentionally stays on the v1.7 generation used by FA's client rather
than silently selecting nixpkgs' containerd 2.4.1. The official archive includes
devmapper code, but actual plugin loading, thinpool setup, unpack, static guest
attachment and boot are later acceptance gates. No daemon or disk provisioning
runs here. Firecracker SDK v1.0.0 compatibility with 1.18 is a runtime gate, not
proven by `--version`. Kernel configuration is a candidate until built and booted.

## Build/check

```sh
python3 tests/build-foundation.py
nix flake check --no-build --no-update-lock-file
nix build -L --no-update-lock-file .#checks.x86_64-linux.fireactions
nix build -L --no-update-lock-file .#checks.x86_64-linux.runtime-contract
nix build -L --no-update-lock-file .#fireactions-kernel -o result-kernel
test -s result-kernel/vmlinux
```

Use `path:.` instead of `.` while reviewing untracked files; Git flakes omit
untracked sources. Parent publication must include all package/patch files.
`--no-build` proves evaluation only. Runtime contracts execute binary version
commands and check packaged tools; they never start services, initialize LVM,
register GitHub runners, or require a Docker socket in a guest.

The workflow runs on feature-branch push, PR or manual dispatch, read-only token,
no persisted checkout credentials, no releases/caches/secrets, 60-minute job
limit, cancellation of superseded same-ref jobs, no suppressed build failures.
Kernel is explicitly built after the small checks. Full images follow T03/T04.
See workspace T02 implementation evidence for actual local results; a workflow
file alone is not evidence of a successful GitHub Actions run.
