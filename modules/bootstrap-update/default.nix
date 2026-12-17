{ config, lib, pkgs, ... }:
let
  cfg = config.services.fireactionsBootstrap;
in {
  imports = [ ./commission.nix ];
  options.services.fireactionsBootstrap.updateFlake = lib.mkOption {
    type = lib.types.nullOr lib.types.str;
    default = null;
    example = "github:example/appliance/accepted#appliance";
    description = "Explicit trusted pull-update flake output. Null disables manual upgrade until a reviewed release/site selects it; no upstream privilege is implied.";
  };

  options.services.fireactionsBootstrap.managementInterfaces = lib.mkOption {
    type = lib.types.listOf lib.types.str;
    default = [];
    example = [ "management0" ];
    description = "Site-approved management interfaces on which to permit SSH. Empty means no firewall opening; never use a job interface or an unisolated home bridge.";
  };

  config = {
    assertions = [{
      assertion = lib.all (name: name != "" && !(lib.hasPrefix "fa" name) && !(lib.hasInfix "+" name) && !(lib.hasInfix "*" name)) cfg.managementInterfaces;
      message = "Bootstrap SSH requires explicit non-job management interfaces (no fa interfaces or wildcards).";
    } {
      assertion = cfg.updateFlake == null || (cfg.updateFlake != "" && lib.hasInfix "#" cfg.updateFlake && !(lib.hasInfix "\n" cfg.updateFlake));
      message = "Bootstrap updateFlake must be an explicit nonempty trusted flake reference including #output.";
    }];
    nix.settings.experimental-features = [ "nix-command" "flakes" ];
    system.autoUpgrade = {
      enable = cfg.updateFlake != null;
      flake = cfg.updateFlake;
      operation = "boot";
      upgrade = false;
      flags = [ "--no-write-lock-file" ];
      allowReboot = false;
      runGarbageCollection = false;
    };
    # autoUpgrade creates a timer through startAt; disable the unit itself, not
    # merely its wantedBy links (which would leave manual timer starts possible).
    systemd.timers.nixos-upgrade.enable = lib.mkForce false;

    users.users.fireactions-admin = {
      isNormalUser = true;
      hashedPassword = "!";
      description = "Appliance operator (runtime-injected SSH key only)";
    };
    services.openssh = {
      enable = true;
      openFirewall = false;
      authorizedKeysInHomedir = false;
      authorizedKeysFiles = lib.mkForce [ "/var/lib/fireactions-admin/authorized_keys" ];
      settings = {
        PermitRootLogin = "no";
        AllowUsers = [ "fireactions-admin" ];
        PasswordAuthentication = false;
        KbdInteractiveAuthentication = false;
        AuthenticationMethods = "publickey";
        PubkeyAuthentication = true;
        # NixOS PAM with unixAuth=false permits key login for a password-locked
        # account. UsePAM=false would let OpenSSH reject the locked account.
        UsePAM = true;
        StrictModes = true;
        AllowTcpForwarding = false;
        AllowAgentForwarding = false;
        X11Forwarding = false;
        PermitTunnel = "no";
      };
    };
    networking.firewall.interfaces = lib.genAttrs cfg.managementInterfaces (_: { allowedTCPPorts = [ 22 ]; });
    security.sudo.extraRules = [{
      users = [ "fireactions-admin" ];
      commands = map (command: { inherit command; options = [ "NOPASSWD" ]; }) [
        "/run/current-system/sw/bin/systemctl start nixos-upgrade.service"
        "/run/current-system/sw/bin/systemctl reboot"
      ];
    }];
    # This contains PUBLIC keys only. sshd reads authorized_keys as the target
    # user, so root:root 0600 beneath 0700 would silently break login. Protected
    # means root-owned and not group/other writable, not unreadable public data.
    system.activationScripts.fireactionsAdminKeys = {
      deps = [ "users" ];
      text = ''
        (
          set -eu
          for parent in / /var /var/lib; do
            test ! -L "$parent" || exit 1
            test "$(${pkgs.coreutils}/bin/stat -c %u "$parent")" = 0 || exit 1
            mode=$(${pkgs.coreutils}/bin/stat -c %a "$parent")
            test "$((0$mode & 022))" = 0 || exit 1
          done
          dir=/var/lib/fireactions-admin
          test ! -L "$dir" || exit 1
          ${pkgs.coreutils}/bin/install -d -o root -g root -m 0755 "$dir"
          test ! -L "$dir/authorized_keys" || exit 1
          if test ! -e "$dir/authorized_keys"; then
            (umask 022; : > "$dir/authorized_keys")
          fi
          test -f "$dir/authorized_keys" || exit 1
          ${pkgs.coreutils}/bin/chown root:root "$dir/authorized_keys"
          ${pkgs.coreutils}/bin/chmod 0644 "$dir/authorized_keys"
          # Do not replace existing contents on activation or boot.
        )
      '';
    };
  };
}
