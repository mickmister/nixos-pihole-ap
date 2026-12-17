{ pkgs }:
let
  inherit (pkgs) lib;
in {
  # Keep the daemon on the same API generation as FA's containerd v1.7 client.
  containerd = pkgs.stdenv.mkDerivation {
    pname = "containerd";
    version = "1.7.36";
    src = pkgs.fetchurl {
      url = "https://github.com/containerd/containerd/releases/download/v1.7.36/containerd-1.7.36-linux-amd64.tar.gz";
      sha256 = "8397454e64fe81d893d26e10f8e393810c15c8ce5b50f6d34bbf1a4d87bfa023";
    };
    nativeBuildInputs = [ pkgs.autoPatchelfHook ];
    buildInputs = [ pkgs.stdenv.cc.cc.lib ];
    sourceRoot = ".";
    dontConfigure = true;
    dontBuild = true;
    installPhase = ''
      mkdir -p $out/bin
      cp bin/* $out/bin/
    '';
    meta = { license = lib.licenses.asl20; platforms = [ "x86_64-linux" ]; };
  };
  inherit (pkgs) firecracker cni-plugins lvm2;
  tc-redirect-tap = pkgs.buildGoModule {
    pname = "tc-redirect-tap";
    version = "0.0.1";
    src = pkgs.fetchFromGitHub {
      owner = "hostinger";
      repo = "tc-redirect-tap";
      rev = "02a0fac858ab2e50340c8cbb48a8e988661132e8";
      hash = "sha256-+CpymU9Lnr54M3LjWCI9PVMn1tA1q7OxZmXWlRPy690=";
    };
    # Upstream's pre-1.17 module metadata predates unsafe.Slice in its x/sys pin.
    # Correct that dependency's language level without changing module contents.
    preBuild = ''export GOFLAGS="$GOFLAGS -gcflags=golang.org/x/sys/unix=-lang=go1.17"'';
    vendorHash = "sha256-cNHrCrWW+olsb88V8Vtl5EI0cUetrGyGNOYnqU9Jt4U=";
    # Tests require privileged network namespaces; runtime acceptance is separate.
    doCheck = false;
    meta = { license = lib.licenses.asl20; platforms = [ "x86_64-linux" ]; };
  };
  fireactions-kernel = (pkgs.linux_6_1.override {
    # Vendored official Firecracker v1.10.1 config, commit
    # 1fcdaec088da9e30c2c111f9feb2649118488361; SHA256
    # 391d8d498f89e56b391be5ea4a7501ebc44e6d094331ecaabdefed1da6b28a96.
    # No module drivers, distro defaults or unpinned remote configuration.
    defconfig = "firecracker_defconfig";
    kernelPatches = [
      { name = "official-firecracker-minimal-config"; patch = ./guests/firecracker-config.patch; }
      { name = "libbpf-c23-const-next-path"; patch = ./guests/libbpf-c23-const.patch; }
    ];
    autoModules = false;
    preferBuiltin = true;
    enableCommonConfig = false;
    structuredExtraConfig = lib.mapAttrs (_: lib.mkForce) (with lib.kernel; {
      # Linux 6.1 KPROBES depends on MODULES. Enable capability, but no =m
      # drivers are selected; all runtime requirements remain built in.
      MODULES = yes;
      PCI = yes;
      BPF_JIT_ALWAYS_ON = yes;
      BPF_JIT_DEFAULT_ON = yes;
      BPF_JIT = yes;
      VIRTIO_PCI = yes;
      VIRTIO_MMIO = yes;
      VIRTIO_BLK = yes;
      VIRTIO_NET = yes;
      VIRTIO_BALLOON = yes;
      VSOCKETS = yes;
      VIRTIO_VSOCKETS = yes;
      SERIAL_8250_CONSOLE = yes;
      IP_PNP = yes;
      DEVTMPFS = yes;
      DEVTMPFS_MOUNT = yes;
      EXT4_FS = yes;
      BPF = yes;
      BPF_SYSCALL = yes;
      BPF_EVENTS = yes;
      CGROUPS = yes;
      CGROUP_BPF = yes;
      NET = yes;
      INET = yes;
      NET_SCHED = yes;
      NET_CLS_ACT = yes;
      NET_CLS_BPF = yes;
      NET_ACT_BPF = yes;
      NET_SCH_INGRESS = yes;
      FTRACE = yes;
      KPROBE_EVENTS = yes;
      KPROBES = yes;
      TRACEPOINTS = yes;
      DEBUG_INFO = yes;
      DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT = yes;
      DEBUG_INFO_BTF = yes;
    });
  }).overrideAttrs (old: {
    # Locked nixpkgs build.nix concatenates/removes per-module certificates.
    # With built-ins only, modules.order is empty: xargs must NOT invoke cat
    # (stdin) or rm (missing operand). Preserve the actual install/BTF pipeline.
    postInstall = builtins.replaceStrings
      [ "xargs -d'\\n' cat" "xargs -d'\\n' rm" ]
      [ "xargs -r -d'\\n' cat" "xargs -r -d'\\n' rm" ]
      old.postInstall + ''
        # build.nix has moved the BTF-bearing ELF to the dev build tree by
        # this point (and may have cd'd into the modules output). Publish a
        # real file in the main output, not a symlink retaining all headers.
        install -m644 "$buildRoot/vmlinux" "$out/vmlinux"
        ${pkgs.stdenv.cc.bintools.targetPrefix}readelf -h "$out/vmlinux"
        ${pkgs.stdenv.cc.bintools.targetPrefix}readelf -S "$out/vmlinux" | grep -F '.BTF'
      '';
  });
}
