# Individual deployments

Add machine-specific configuration here only when needed: host name, actual
interfaces/VLANs, subnets, storage and update policy. Import a target rather than
duplicating its role modules. Keep reusable factory-image defaults in `targets/`.

Supply enrollment credentials and runner keys out of band at runtime, never as
literal Nix values, committed files, Nix-store material or public image content.
Installation `system.stateVersion` belongs to each installed system and must not
be bumped merely because the nixpkgs release changes.
