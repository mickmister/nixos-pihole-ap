{ ... }:
{
  imports = [ ../targets/fireactions-proxmox ../modules/fireactions/boot-check.nix ];
  system.stateVersion = "25.11";
  services.fireactionsHost.enable = true;
  services.fireactionsHost.autoStart = false;
  boot.loader.grub = { enable = true; device = "/dev/vda"; };
  boot.growPartition = true;
  boot.kernelParams = [ "console=ttyS0" ];
  fileSystems."/" = { device = "/dev/disk/by-label/nixos"; fsType = "ext4"; autoResize = true; };
  networking.useDHCP = true;
  users.users.root.hashedPassword = "!";
  services.openssh.enable = false;
  # OS/controller/evidence occupy distinct directories on the persistent OS
  # disk; site mounts can give controller/evidence dedicated volumes. Thinpool
  # is ALWAYS an additional explicitly provisioned data device, never this disk.
}
