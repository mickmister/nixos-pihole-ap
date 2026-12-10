{ pkgs, ... }:
{
  systemd.services.fireactions-ordinary-boot-check = {
    description = "Opt-in secret-free ordinary first-boot contract";
    wantedBy = [ "multi-user.target" ];
    after = [ "systemd-user-sessions.service" "fireactions-agent.service" ];
    unitConfig.ConditionKernelCommandLine = "fireactions.bootcheck=1";
    serviceConfig = { Type = "oneshot"; StandardOutput = "journal+console"; StandardError = "journal+console"; };
    path = [ pkgs.coreutils pkgs.systemd pkgs.iproute2 ];
    script = ''
      set -eu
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
        test "$(systemctl is-enabled sshd.service 2>/dev/null || true)" != enabled
        test "$(systemctl is-active fireactions.target || true)" = inactive
        test -x /run/current-system/sw/bin/firecracker
        test -f /etc/fireactions/containerd.toml
      fi
      echo FIREACTIONS_ORDINARY_BOOT_PASS >/dev/ttyS0
    '';
  };
}
