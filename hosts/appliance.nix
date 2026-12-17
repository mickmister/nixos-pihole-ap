{ ... }:
{
  imports = [ ../hardware/proxmox ../modules/bootstrap-update ];
  system.stateVersion = "25.11";
  networking.hostName = "appliance";
  # Contract: exactly one outer virtio NIC in PCI slot 18 (Proxmox net0).
  # No personal MAC/address is baked in. Installer must verify this topology.
  systemd.network.enable = true;
  networking.useDHCP = false;
  systemd.network.links."10-management" = {
    matchConfig.Path = "pci-0000:00:12.0";
    linkConfig.Name = "management0";
  };
  systemd.network.networks."10-management" = {
    matchConfig.Name = "management0";
    networkConfig.DHCP = "ipv4";
  };
  # Closed until deployment proves isolation, DHCP, route, DNS and key injection.
  services.fireactionsBootstrap.managementInterfaces = [];
  boot.loader.grub = { enable = true; device = "/dev/vda"; };
  boot.growPartition = true;
  boot.kernelParams = [ "console=ttyS0" ];
  fileSystems."/" = { device = "/dev/disk/by-label/nixos"; fsType = "ext4"; autoResize = true; };
  users.users.root.hashedPassword = "!";
  # No FireActions runtime, runner, job ports, data disk or authority credentials.
}
