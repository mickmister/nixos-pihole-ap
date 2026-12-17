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
      deliverySource = lib.cleanSourceWith {
        src = ./.;
        filter = path: type:
          let name = baseNameOf path;
              relative = lib.removePrefix ((toString ./.) + "/") (toString path);
          in !(relative == "models" || lib.hasPrefix "models/" relative
            || builtins.elem name [ ".git" "__pycache__" ".pytest_cache" "artifacts"
            ".swamp" ".swamp.yaml" ".swamp-sources.yaml" "site-local" "vaults" "proxmox-ca.pem"
            "node_modules" ".direnv" ".opencode" ".claude" ])
            && !(builtins.elem relative [ "extensions/models/github_delivery.ts" "extensions/models/github_research.ts" "extensions/models/proxmox_commissioning.ts" "extensions/models/proxmox_image_upload.ts" ])
            && !(lib.hasPrefix "result" name) && !(lib.hasSuffix ".pyc" name)
            && !(lib.any (suffix: lib.hasSuffix suffix name) [ ".qcow2" ".vma" ".zip" ".tar.gz" ".pem.key" ]);
      };
      applianceHost = lib.nixosSystem { inherit system; modules = [ ./hosts/appliance.nix ]; };
      applianceDisk = import (nixpkgs + "/nixos/lib/make-disk-image.nix") {
        inherit pkgs lib;
        config = applianceHost.config;
        name = "nixos-updateable-appliance-qcow2";
        format = "qcow2";
        partitionTableType = "legacy";
        diskSize = "auto";
        additionalSpace = "2048M";
      };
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
        applianceBootstrap = import ./modules/bootstrap-update;
        preparedAppliance = import ./modules/prepared-appliance;
      };
      nixosConfigurations.fireactions-proxmox = host;
      nixosConfigurations.appliance = applianceHost;
      packages.${system} = runtime // guests // {
        appliance-qcow2 = applianceDisk;
        qemu-tools = pkgs.buildEnv {
          name = "fireactions-ordinary-boot-tools";
          paths = [ pkgs.qemu_kvm pkgs.e2fsprogs ];
        };
        delivery-source = pkgs.runCommand "fireactions-delivery-source" {
          nativeBuildInputs = [ pkgs.python3 ];
        } ''
          mkdir -p $out
          python3 ${deliverySource}/tools/host-install/source-manifest.py > $out/source-manifest.json
          tar --sort=name --mtime=@1 --owner=0 --group=0 --numeric-owner \
            -czf $out/source.tar.gz -C ${deliverySource} .
        '';
        guest-kernel-config = runtime.fireactions-kernel.configfile;
        host-qcow2 = hostDisk;
        host-system = host.config.system.build.toplevel;
        runtime-closure = let
          package = import ./modules/fireactions/runtime-package.nix { inherit pkgs; };
          closure = pkgs.closureInfo { rootPaths = [ package ]; };
        in pkgs.runCommand "fireactions-runtime-closure" {} ''
          mkdir -p $out staging
          cp ${closure}/registration staging/nix-path-registration
          echo ${package} > staging/runtime-path
          tar --sort=name --mtime=@1 --owner=0 --group=0 --numeric-owner \
            -czf $out/runtime-closure.tar.gz -C staging nix-path-registration runtime-path \
            -C / --files-from=<(cut -c2- ${closure}/store-paths)
        '';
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
          fireactions = {
            version = fireactions.version; source = toString fireactions.src;
            upstreamRev = "c275dc49d283bd4c322f967ddd87e86c21bf0a28";
            patches = lib.genAttrs [ "repository-registration.patch" "lifecycle.patch" "bounded-mmds-test.patch" ]
              (name: builtins.hashFile "sha256" (./packages/fireactions + "/${name}"));
          };
          sourceManifest = "source-manifest.json contains every bundled source/lock/helper/publisher/patch hash and activation status";
          containerd = runtime.containerd.version;
          kernel = { version = runtime.fireactions-kernel.version; drv = runtime.fireactions-kernel.drvPath; };
          outputs = lib.mapAttrs (_: p: p.drvPath) guests;
          host = host.config.system.build.toplevel.drvPath;
          runtimePackage = toString (import ./modules/fireactions/runtime-package.nix { inherit pkgs; });
          acceptance = "input identities only; observed validation levels belong to CI artifact manifest, target gates remain pending";
        }));
        runtime-test-tools = pkgs.buildEnv {
          name = "fireactions-isolated-test-tools";
          paths = [ pkgs.python3 pkgs.git pkgs.squid pkgs.nftables pkgs.iproute2 pkgs.iptables pkgs.conntrack-tools pkgs.util-linux pkgs.coreutils pkgs.bash ];
        };
        runtime-native-firewall = pkgs.runCommand "fireactions-native-firewall" {} ''
          cp ${lib.head (lib.splitString " " (lib.removePrefix "@" host.config.systemd.services.firewall.serviceConfig.ExecStart))} $out
        '';
        fireactions-pool-fixture = fireactions.overrideAttrs (old: {
          pname = "fireactions-pool-fixture";
          postPatch = (old.postPatch or "") + ''
            cp ${./tests/runtime-enforcement/fa_fixture_test.go} server/runtime_external_test.go
          '';
          buildPhase = ''
            runHook preBuild
            go test -c -o fa-pool-fixture ./server
            runHook postBuild
          '';
          doCheck = false;
          installPhase = ''mkdir -p $out/bin; cp fa-pool-fixture $out/bin/'';
        });
        fireactions-runtime = import ./modules/fireactions/runtime-package.nix { inherit pkgs; };
        inherit fireactions;
        default = fireactions;
      };
      templates.appliance = {
        path = ./templates/appliance;
        description = "Explicit same-output initial-image and manual-pull appliance wrapper";
      };
      checks.${system} = {
        inherit fireactions;
        enforcement-state = pkgs.runCommand "fireactions-enforcement-state" { nativeBuildInputs = [ pkgs.python3 ]; } ''
          cp -r ${./lib} lib
          mkdir -p tests tools packages
          cp ${./packages/runtime.nix} packages/runtime.nix
          cp -r ${./tests/runtime-enforcement} tests/runtime-enforcement
          cp -r ${./tools/guest-admission} tools/guest-admission
          chmod -R u+w .
          export PYTHONPATH=$PWD/lib PYTHONDONTWRITEBYTECODE=1
          python3 -m unittest discover -s tests/runtime-enforcement -p 'test_*.py' -v
          touch $out
        '';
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
