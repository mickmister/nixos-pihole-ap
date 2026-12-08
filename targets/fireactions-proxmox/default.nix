{ lib, ... }:
{
  imports = [
    ../../modules/common
    ../../hardware/proxmox
  ];

  networking.hostName = lib.mkDefault "fireactions";

  # Add the selected FireActions role after nested KVM and guest networking
  # have been verified. Guest microVMs have a separate image lifecycle.
}
