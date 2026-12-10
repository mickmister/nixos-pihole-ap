{ config, lib, pkgs, ... }:
let
  cfg = config.services.fireactionsHost;
  runtime = import ../../packages/runtime.nix { inherit pkgs; };
  fa = pkgs.callPackage ../../packages/fireactions { };
  containerdConfig = (pkgs.formats.toml { }).generate "containerd-fireactions.toml" {
    version = 2;
    root = "/var/lib/fireactions/containerd";
    state = "/run/fireactions-containerd";
    disabled_plugins = [ "io.containerd.grpc.v1.cri" ];
    grpc.address = "/run/fireactions-containerd/containerd.sock";
    plugins."io.containerd.snapshotter.v1.devmapper" = {
      pool_name = "fireactions-thinpool";
      root_path = "/var/lib/fireactions/containerd/devmapper";
      base_image_size = "8GB";
      discard_blocks = true;
    };
  };
  preflight = pkgs.writeShellScript "fireactions-preflight" ''
    set -eu
    test -c /dev/kvm
    test -e /dev/mapper/fireactions-thinpool
    ${pkgs.python3}/bin/python3 ${./storage-check.py}
    ${pkgs.python3}/bin/python3 ${./runtime-config.py} /var/lib/fireactions/runtime/config-input.json /var/lib/fireactions/runtime/config.yaml
    test "$(stat -c '%u:%a' /var/lib/fireactions/runtime/config.yaml)" = '0:600'
    test "$(stat -c '%u:%a' /var/lib/fireactions/runtime/github-app.pem)" = '0:600'
    # T06/T08 must install and verify the controller before the target is usable.
    test -S /run/fireactions-attachment/control.sock
  '';
in {
  options.services.fireactionsHost = {
    enable = lib.mkEnableOption "FireActions host foundation";
    autoStart = lib.mkOption {
      type = lib.types.bool; default = false;
      description = "Start only after external runtime provisioning and T06/T08 integration.";
    };
  };
  config = lib.mkIf cfg.enable {
    boot.kernelModules = [ "kvm-intel" "kvm-amd" "dm-thin-pool" "tun" "vhost_vsock" ];
    boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
    environment.systemPackages = [ fa runtime.containerd runtime.firecracker runtime.lvm2
      pkgs.nftables pkgs.iproute2 pkgs.conntrack-tools pkgs.python3 pkgs.jq pkgs.util-linux ];
    environment.etc."fireactions/containerd.toml".source = containerdConfig;
    systemd.tmpfiles.rules = [
      "d /var/lib/fireactions 0700 root root -"
      "d /var/lib/fireactions/runtime 0700 root root -"
      "d /var/lib/fireactions/controller 0700 root root -"
      "d /var/lib/fireactions/evidence 0700 root root -"
      "d /run/fireactions-attachment 0700 root root -"
      "d /run/fireactions-supervisor 0700 root root -"
    ];
    systemd.targets.fireactions = {
      description = "Provisioned FireActions generation runtime";
      wantedBy = lib.optional cfg.autoStart "multi-user.target";
      requires = [ "fireactions-containerd.service" "fireactions-supervisor.service" ];
      # Ordering is not a revoke mechanism. Independent watchdog + expiring
      # kernel permits remain mandatory when T08 connects the controller.
    };
    systemd.services.fireactions-containerd = {
      partOf = [ "fireactions.target" ];
      before = [ "fireactions-manager.service" ];
      path = [ runtime.lvm2 pkgs.kmod ];
      serviceConfig = {
        Type = "notify";
        ExecStartPre = preflight;
        ExecStart = "${runtime.containerd}/bin/containerd --config ${containerdConfig}";
        Delegate = true;
        KillMode = "mixed";
        Restart = "on-failure";
        LimitNOFILE = 1048576;
      };
    };
    systemd.services.fireactions-manager = {
      wantedBy = [ "fireactions.target" ];
      requires = [ "fireactions-containerd.service" "fireactions-supervisor.service" ];
      after = [ "fireactions-containerd.service" ];
      partOf = [ "fireactions.target" ];
      path = [ runtime.firecracker runtime.containerd runtime.lvm2 pkgs.iproute2 ];
      serviceConfig = {
        ExecStartPre = preflight;
        ExecStart = "${fa}/bin/fireactions server --config /var/lib/fireactions/runtime/config.yaml";
        UMask = "0077";
        Restart = "no";
      };
    };
    systemd.services.fireactions-supervisor = {
      description = "Independent progress/deadline fence foundation";
      after = [ "fireactions-manager.service" ];
      partOf = [ "fireactions.target" ];
      path = [ pkgs.nftables pkgs.systemd ];
      serviceConfig = {
        ExecStart = "${pkgs.python3}/bin/python3 ${./supervisor.py}";
        UMask = "0077";
        Restart = "no";
      };
    };
    # No automatic data-device formatting, pool creation or SSH credentials.
    services.openssh.enable = lib.mkDefault false;
  };
}
