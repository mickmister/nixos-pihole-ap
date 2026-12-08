# Raspberry Pi 4 platform

The confirmed board is **Raspberry Pi 4 Model B**; RAM capacity and USB Ethernet
adapter/chipset are not yet known. The first Pi image is planned to use ARM64,
microSD, built-in Ethernet WAN and a USB 3
Ethernet LAN adapter. Select and pin the actual NixOS-compatible hardware/boot
configuration before adding `default.nix`; a generic ARM image is not evidence
of Pi 4 boot compatibility.

Record RAM capacity, adapter chipset, storage and power supply; do not infer them
from the confirmed board model. Validate stable
interface assignment, initial boot, firmware/bootloader behavior, watchdog,
boot-attempt counting and known-good fallback on physical hardware. A generic
extlinux configuration and NixOS generations do not establish unattended
rollback. Keep these platform-specific checks out of the Proxmox target.
