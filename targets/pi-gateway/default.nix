{ lib, ... }:
{
  imports = [ ../../modules/common ];

  networking.hostName = lib.mkDefault "pi-gateway";
  networking.nftables.enable = true;
  networking.enableIPv6 = lib.mkDefault false;

  # Add the verified Pi hardware, gateway role and factory-image modules here
  # once implemented. This foundation does not enable routing or client access.
}
