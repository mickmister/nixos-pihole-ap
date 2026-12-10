{
  description = "Composable NixOS images for a Pi gateway and FireActions runners";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/4d32be5ef474bfdd57d7074c70e61e1f029b62af";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      lib = nixpkgs.lib;
      pkgs = import nixpkgs { inherit system; };
      fireactions = pkgs.callPackage ./packages/fireactions { };
      runtime = import ./packages/runtime.nix { inherit pkgs; };
      guests = import ./packages/guests { inherit pkgs nixpkgs system fireactions; };
      host = lib.nixosSystem { inherit system; modules = [ ./hosts/fireactions-proxmox.nix ]; };
      hostDisk = import (nixpkgs + "/nixos/lib/make-disk-image.nix") {
        inherit pkgs lib;
        config = host.config;
        name = "fireactions-proxmox-qcow2";
        format = "qcow2";
        partitionTableType = "legacy";
        diskSize = "auto";
        additionalSpace = "2048M";
      };
    in {
      nixosModules = {
        common = import ./modules/common;
        proxmoxGuest = import ./hardware/proxmox;
        piGateway = import ./targets/pi-gateway;
        fireactionsProxmox = import ./targets/fireactions-proxmox;
      };
      nixosConfigurations.fireactions-proxmox = host;
      packages.${system} = runtime // guests // {
        qemu-tools = pkgs.buildEnv {
          name = "fireactions-ordinary-boot-tools";
          paths = [ pkgs.qemu_kvm pkgs.e2fsprogs ];
        };
        guest-kernel-config = runtime.fireactions-kernel.configfile;
        host-qcow2 = hostDisk;
        host-system = host.config.system.build.toplevel;
        host-closure = let
          closure = pkgs.closureInfo { rootPaths = [ host.config.system.build.toplevel ]; };
        in pkgs.runCommand "fireactions-host-closure" { } ''
          mkdir -p $out staging
          cp ${closure}/registration staging/nix-path-registration
          echo ${host.config.system.build.toplevel} > staging/system-path
          # Archive the full system closure, not just its top-level symlink.
          tar --sort=name --mtime=@1 --owner=0 --group=0 --numeric-owner \
            -czf $out/system-closure.tar.gz -C staging nix-path-registration system-path \
            -C / --files-from=<(cut -c2- ${closure}/store-paths)
        '';
        image-manifest = pkgs.writeText "image-build-inputs.json" (builtins.unsafeDiscardStringContext (builtins.toJSON {
          schema = 1;
          architecture = system;
          nixpkgs = { inherit (nixpkgs) rev narHash; };
          fireactions = { version = fireactions.version; source = toString fireactions.src; };
          containerd = runtime.containerd.version;
          kernel = { version = runtime.fireactions-kernel.version; drv = runtime.fireactions-kernel.drvPath; };
          outputs = lib.mapAttrs (_: p: p.drvPath) guests;
          host = host.config.system.build.toplevel.drvPath;
          acceptance = "build hashes and actual validations recorded by CI; boot and integration pending";
        }));
        inherit fireactions;
        default = fireactions;
      };
      checks.${system} = {
        inherit fireactions;
        runtime-contract = pkgs.runCommand "fireactions-runtime-contract" { } ''
          ${runtime.containerd}/bin/containerd --version
          ${runtime.containerd}/bin/ctr version --help >/dev/null
          ${runtime.firecracker}/bin/firecracker --version
          test -x ${runtime.cni-plugins}/bin/bridge
          test -x ${runtime.tc-redirect-tap}/bin/tc-redirect-tap
          test -x ${lib.getBin runtime.lvm2}/bin/dmsetup
          touch $out
        '';
      };
    };
}
