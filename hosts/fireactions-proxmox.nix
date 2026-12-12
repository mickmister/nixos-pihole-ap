{ ... }:
{
  imports = [ ../targets/fireactions-proxmox ../modules/fireactions/boot-check.nix ../modules/bootstrap-update ];
  system.stateVersion = "25.11";
  services.fireactionsHost.enable = true;
  services.fireactionsHost.autoStart = false;
  # Existing deployment output retains the explicitly agreed site update policy.
  # Reusable bootstrap module has no default privileged upstream.
  services.fireactionsBootstrap.updateFlake = "github:mickmister/nixos-pihole-ap/deploy/fireactions#fireactions-proxmox";
  boot.loader.grub = { enable = true; device = "/dev/vda"; };
  boot.growPartition = true;
  boot.kernelParams = [ "console=ttyS0" ];
  fileSystems."/" = { device = "/dev/disk/by-label/nixos"; fsType = "ext4"; autoResize = true; };
  networking.useDHCP = true;
  users.users.root.hashedPassword = "!";
  # OS/controller/evidence occupy distinct directories on the persistent OS
  # disk; site mounts can give controller/evidence dedicated volumes. Thinpool
  # is ALWAYS an additional explicitly provisioned data device, never this disk.
}
