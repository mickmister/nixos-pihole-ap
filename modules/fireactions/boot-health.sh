# Sourced by the opt-in ordinary boot service, host branch only.
# Type=exec (not oneshot) lets multi-user.target and the startup transaction
# finish while this bounded observer runs; otherwise is-system-running deadlocks.
healthy() {
  test "$(systemctl is-system-running 2>/dev/null || true)" = running || return 1
  for unit in multi-user.target local-fs.target \
    systemd-journald.service systemd-udevd.service systemd-logind.service \
    dbus.service dbus.socket firewall.service; do
    systemctl is-active --quiet "$unit" || return 1
  done
  test "$(systemctl show --property=NFailedUnits --value)" = 0 || return 1
  # Running but unreachable D-Bus is not healthy. Exercise the actual system bus.
  timeout 5 busctl --system --timeout=3 call org.freedesktop.DBus \
    /org/freedesktop/DBus org.freedesktop.DBus ListNames >/dev/null || return 1
}

# Two healthy observations, with no systemd failure reset/restart by this check.
deadline=$((SECONDS + 150))
stable=0
while test "$SECONDS" -lt "$deadline"; do
  if healthy; then stable=$((stable + 1)); else stable=0; fi
  if test "$stable" -ge 2; then break; fi
  sleep 2
done
test "$stable" -ge 2

# Root must be the real factory filesystem, mounted writable, not initramfs.
test "$(findmnt -n -o FSTYPE /)" = ext4
findmnt -n -o OPTIONS / | grep -Eq '(^|,)rw(,|$)'
test "$(findmnt -n -o UUID /)" = "$(blkid -s UUID -o value /dev/disk/by-label/nixos)"
test -n "$(findmnt -n -o UUID /)"
test "$(readlink -f /run/current-system)" = "$(readlink -f /run/booted-system)"
grep -Eq '^[0-9a-f]{32}$' /etc/machine-id
! grep -qx '00000000000000000000000000000000' /etc/machine-id
test -w /etc
test -w /var/lib
# Preserve the factory posture: no SSH listener and no provisioned runner stack.
case "$(systemctl is-enabled sshd.service 2>/dev/null || true)" in
  enabled|enabled-runtime|linked|linked-runtime|alias) exit 1 ;;
esac
test "$(systemctl is-active sshd.service || true)" = inactive
test "$(systemctl is-active fireactions.target || true)" = inactive
test "$(systemctl is-enabled fireactions.target 2>/dev/null || true)" != enabled
test -x /run/current-system/sw/bin/firecracker
test -f /etc/fireactions/containerd.toml
# Include successful state in the serial evidence, not only a marker.
systemctl is-system-running
systemctl --no-pager --failed
findmnt /
busctl --system --timeout=3 status org.freedesktop.DBus
journalctl -b --no-pager -n 100 -o short-monotonic \
  -u dbus.service -u dbus-broker.service -u systemd-logind.service
