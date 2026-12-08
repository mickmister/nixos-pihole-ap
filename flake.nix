{
  description = "Composable NixOS images for a Pi gateway and FireActions runners";

  # Module-only foundation. Add pinned inputs and image outputs when the first
  # hardware configuration and image builder are selected.
  outputs = { self }: {
    nixosModules = {
      common = import ./modules/common;
      proxmoxGuest = import ./hardware/proxmox;
      piGateway = import ./targets/pi-gateway;
      fireactionsProxmox = import ./targets/fireactions-proxmox;
    };
  };
}
