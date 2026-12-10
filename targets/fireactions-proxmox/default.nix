{ lib, ... }:
{
  imports = [
    ../../modules/common
    ../../hardware/proxmox
    ../../modules/fireactions
  ];

  networking.hostName = lib.mkDefault "fireactions";

  # Composition exports the opt-in role; hosts explicitly enable it. Guest
  # microVMs have a separate image lifecycle and pending boot acceptance.
}
