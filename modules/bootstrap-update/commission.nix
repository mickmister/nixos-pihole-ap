{ config, pkgs, lib, ... }:
let
  cfg = config.services.fireactionsBootstrap;
  helper = pkgs.writeShellApplication {
    name = "fireactions-commission";
    runtimeInputs = [ pkgs.coreutils pkgs.openssh pkgs.jq pkgs.util-linux pkgs.systemd pkgs.gnugrep pkgs.diffutils ];
    text = ''
      test "$(id -u)" = 0
      test "$#" -ge 1
      action=$1
      case "$action" in inspect) test "$#" = 1 ;; install) test "$#" = 2 ;; *) exit 1 ;; esac
      exec 9>/run/fireactions-commission.lock
      flock -x 9
      dir=/var/lib/fireactions-admin
      file=$dir/authorized_keys
      for p in / /var /var/lib "$dir" "$file" /etc /etc/ssh /etc/ssh/ssh_host_ed25519_key.pub; do
        test ! -L "$p"
        test "$(stat -c %u "$p")" = 0
        mode=$(stat -c %a "$p")
        test "$((0$mode & 022))" = 0
      done
      test -d "$dir"
      test -f "$file"
      test "$(stat -c %a "$dir")" = 755
      test "$(stat -c %a "$file")" = 644
      test -d /sys/class/net/management0
      test "$(systemctl show nixos-upgrade.service -p LoadState --value)" = loaded
      if systemctl is-enabled nixos-upgrade.timer >/dev/null 2>&1; then exit 1; fi
      if test "$action" = install; then
        # No shell interpolation or eval; exact Ed25519 record only, no options/comment.
        printf '%s\n' "$2" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]{68}=?$'
        tmp=$(mktemp "$dir/.key.XXXXXX")
        trap 'rm -f "$tmp"' EXIT
        printf '%s\n' "$2" > "$tmp"
        ssh-keygen -lf "$tmp" >/dev/null
        # Never overwrite another operator's key or an uncertain multi-key state.
        if test -s "$file"; then cmp -s "$file" "$tmp"; fi
        chown root:root "$tmp"
        chmod 0644 "$tmp"
        mv -T "$tmp" "$file"
      fi
      keyFingerprint=""
      if test -s "$file"; then keyFingerprint=$(ssh-keygen -lf "$file" -E sha256 | cut -d ' ' -f 2); fi
      hostKey=$(cut -d ' ' -f 1,2 /etc/ssh/ssh_host_ed25519_key.pub)
      hostFingerprint=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256 | cut -d ' ' -f 2)
      jq -n --arg contract fireactions-management0-v1 \
        --arg operation ${lib.escapeShellArg config.system.autoUpgrade.operation} \
        --argjson automaticReboot ${lib.escapeShellArg (builtins.toJSON config.system.autoUpgrade.allowReboot)} \
        --argjson timerEnabled ${lib.escapeShellArg (builtins.toJSON config.systemd.timers.nixos-upgrade.enable)} \
        --arg updateFlake ${lib.escapeShellArg (if cfg.updateFlake == null then "" else cfg.updateFlake)} \
        --arg keyFingerprint "$keyFingerprint" --arg hostKey "$hostKey" --arg hostFingerprint "$hostFingerprint" \
        '{contract:$contract,updateFlake:$updateFlake,interface:"management0",upgradeOperation:$operation,automaticReboot:$automaticReboot,timerEnabled:$timerEnabled,keyFingerprint:$keyFingerprint,hostKey:$hostKey,hostFingerprint:$hostFingerprint}'
    '';
  };
in {
  config = {
    environment.systemPackages = [ helper ];
    environment.etc."fireactions-bootstrap.json".text = builtins.toJSON {
      contract = "fireactions-management0-v1";
      updateFlake = cfg.updateFlake;
      managementInterfaces = cfg.managementInterfaces;
    };
  };
}
