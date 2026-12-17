{ config, lib, ... }:
{
  imports = [ ../../hosts/appliance.nix ];
  options.fireactionsPrepared.updateFlake = lib.mkOption {
    type = lib.types.str;
    description = "Required public trusted update output used by BOTH initial disk and remote generations.";
  };
  config = {
    services.fireactionsBootstrap = {
      updateFlake = config.fireactionsPrepared.updateFlake;
      managementInterfaces = lib.mkForce [ "management0" ];
    };
  };
}
