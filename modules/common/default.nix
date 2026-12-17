{ lib, ... }:
{
  # Target roles explicitly add any required listeners or update machinery.
  networking.firewall.enable = lib.mkDefault true;
  services.openssh.enable = lib.mkDefault false;
  system.autoUpgrade.enable = lib.mkDefault false;
}
