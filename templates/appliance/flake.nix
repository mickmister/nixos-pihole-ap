{
  description = "Explicit prepared appliance wrapper; edit and lock before building";
  inputs.fireactions.url = "github:EXAMPLE/REVIEWED-FIREACTIONS-SOURCE/EXACT-REVISION";
  inputs.nixpkgs.follows = "fireactions/nixpkgs";
  outputs = { self, fireactions, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      # Operator MUST select their own public trusted output. No personal default.
      updateFlake = "github:EXAMPLE/APPLIANCE/ACCEPTED-BRANCH#appliance";
      host = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [ fireactions.nixosModules.preparedAppliance {
          fireactionsPrepared.updateFlake = updateFlake;
        } ];
      };
      disk = import (nixpkgs + "/nixos/lib/make-disk-image.nix") {
        inherit pkgs; lib = nixpkgs.lib; config = host.config;
        name = "prepared-appliance"; format = "qcow2";
        partitionTableType = "legacy"; diskSize = "auto"; additionalSpace = "2048M";
      };
    in {
      nixosConfigurations.appliance = host;
      packages.${system}.appliance-qcow2 = disk;
      checks.${system}.bootstrap-contract = assert host.config.services.fireactionsBootstrap.updateFlake == updateFlake;
        assert host.config.services.fireactionsBootstrap.managementInterfaces == [ "management0" ];
        assert host.config.system.autoUpgrade.operation == "boot";
        assert !host.config.system.autoUpgrade.allowReboot;
        pkgs.runCommand "bootstrap-contract" {} "touch $out";
    };
}
