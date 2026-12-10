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
    in {
      nixosModules = {
        common = import ./modules/common;
        proxmoxGuest = import ./hardware/proxmox;
        piGateway = import ./targets/pi-gateway;
        fireactionsProxmox = import ./targets/fireactions-proxmox;
      };
      packages.${system} = runtime // {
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
