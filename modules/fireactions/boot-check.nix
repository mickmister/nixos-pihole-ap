{ pkgs, ... }:
{
  systemd.services.fireactions-ordinary-boot-check = {
    description = "Opt-in secret-free ordinary first-boot contract";
    wantedBy = [ "multi-user.target" ];
    after = [ "systemd-user-sessions.service" "fireactions-agent.service" ];
    unitConfig.ConditionKernelCommandLine = "fireactions.bootcheck=1";
    serviceConfig = {
      Type = "exec";
      TimeoutStartSec = 240;
      RuntimeMaxSec = 240;
      StandardOutput = "journal+console";
      StandardError = "journal+console";
    };
    path = [ pkgs.coreutils pkgs.systemd pkgs.iproute2 pkgs.util-linux pkgs.gnugrep ];
    # ExecStopPost also runs on timeout/signal, when the script cannot trap EXIT.
    postStop = ''
      if test ! -e /run/fireactions-ordinary-boot-pass; then
        echo FIREACTIONS_ORDINARY_BOOT_DIAGNOSTICS_BEGIN
        timeout 10 systemctl --no-pager --full status dbus.service dbus-broker.service \
          systemd-journald.service systemd-logind.service fireactions-ordinary-boot-check.service || true
        timeout 10 systemctl --no-pager --failed || true
        timeout 10 systemctl --no-pager list-jobs || true
        timeout 10 systemctl show --property=SystemState,NFailedUnits || true
        timeout 10 findmnt || true
        timeout 10 journalctl -b --no-pager -n 400 -o short-monotonic || true
        timeout 10 journalctl -b --no-pager -n 200 -o short-monotonic \
          -u dbus.service -u dbus-broker.service -u systemd-logind.service || true
        echo FIREACTIONS_ORDINARY_BOOT_DIAGNOSTICS_END
        echo FIREACTIONS_ORDINARY_BOOT_FAIL >/dev/ttyS0
      fi
    '';
    script = ''
      set -eu
      rm -f /run/fireactions-ordinary-boot-pass
      if test -f /etc/fireactions/guest-contract.json; then
        # This is the FIRST activation, with fresh /run, not a second activation.
        test ! -L '/usr/local/bin/*'
        for cmd in git curl env bash python3; do test -x /usr/local/bin/$cmd; done
        test -x /sbin/init
        test -x /usr/bin/fireactions
        /usr/bin/fireactions --version
        ${pkgs.util-linux}/bin/runuser -u runner -- ${pkgs.coreutils}/bin/env -i \
          HOME=/opt/runner USER=runner LOGNAME=runner \
          PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
          /opt/runner/run.sh --version
        systemctl cat fireactions-agent.service | grep 'fireactions.*agent'
        # Invocation proves systemd launched the actual agent; ordinary QEMU
        # supplies no MMDS/vsock, so active/registration success is NOT asserted.
        started=$(systemctl show fireactions-agent.service --property=ExecMainStartTimestampMonotonic --value)
        test "$started" -gt 0
        ip -4 addr show dev eth0 | grep '10.231.0.2/30'
      else
        ${builtins.readFile ./boot-health.sh}
      fi
      touch /run/fireactions-ordinary-boot-pass
      echo FIREACTIONS_ORDINARY_BOOT_PASS >/dev/ttyS0
    '';
  };
}
