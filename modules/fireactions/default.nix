{ config, lib, pkgs, ... }:
let
  cfg = config.services.fireactionsHost;
  runtime = import ../../packages/runtime.nix { inherit pkgs; };
  fa = pkgs.callPackage ../../packages/fireactions { };
  enforcement = import ./runtime-package.nix { inherit pkgs; };
  runtimePaths = pkgs.writeText "fireactions-runtime-paths.json" (builtins.toJSON {
    git = "${pkgs.git}/bin/git"; ca_file = "${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt";
    credential_helper = "${enforcement}/bin/fireactions-policy-credential";
    squid = "${pkgs.squid}/bin/squid"; ip = "${pkgs.iproute2}/bin/ip";
    nft = "${pkgs.nftables}/bin/nft"; conntrack = "${pkgs.conntrack-tools}/bin/conntrack";
    setpriv = "${pkgs.util-linux}/bin/setpriv"; python = "${pkgs.python3}/bin/python3";
    storage_check = toString ./storage-check.py;
    state_directory = "/var/lib/fireactions/controller";
    run_directory = "/run/fireactions-attachment";
  });
  controllerPreflight = pkgs.writeShellScript "fireactions-controller-config" ''
    set -eu
    ${pkgs.python3}/bin/python3 ${./runtime-provision.py} /var/lib/fireactions/runtime/enforcement-input.json ${runtimePaths} /run/fireactions-attachment/config.json
  '';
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
      description = "Start only after external provisioning and independent runtime/image acceptance.";
    };
  };
  config = lib.mkIf cfg.enable {
    boot.kernelModules = [ "kvm-intel" "kvm-amd" "dm-thin-pool" "tun" "vhost_vsock" ];
    boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
    # Native firewall positive path; independent runtime netdev/INPUT guards
    # still require exact TAP, source/destination identity and timed permit.
    # Never trust fa* wholesale or open these ports on management interfaces.
    networking.firewall.interfaces."fa+".allowedTCPPorts = [ 3127 3128 3129 ];
    environment.systemPackages = [ fa enforcement pkgs.squid runtime.containerd runtime.firecracker runtime.lvm2
      pkgs.nftables pkgs.iproute2 pkgs.conntrack-tools pkgs.python3 pkgs.jq pkgs.util-linux pkgs.gh pkgs.cacert ];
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
      requires = [ "fireactions-containerd.service" "fireactions-controller.service" "fireactions-supervisor.service" ];
      # Ordering is not a revoke mechanism: independent runtime supervisor
      # renews expiring kernel permits only after controller reconciliation.
    };
    systemd.services.fireactions-containerd = {
      partOf = [ "fireactions.target" ];
      before = [ "fireactions-manager.service" ];
      requires = [ "fireactions-controller.service" ];
      after = [ "fireactions-controller.service" ];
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
      requires = [ "fireactions-containerd.service" "fireactions-controller.service" "fireactions-supervisor.service" ];
      after = [ "fireactions-containerd.service" "fireactions-controller.service" "fireactions-supervisor.service" ];
      bindsTo = [ "fireactions-controller.service" "fireactions-supervisor.service" ];
      partOf = [ "fireactions.target" ];
      path = [ runtime.firecracker runtime.containerd runtime.lvm2 pkgs.iproute2 ];
      serviceConfig = {
        ExecStartPre = preflight;
        ExecStart = "${fa}/bin/fireactions server --config /var/lib/fireactions/runtime/config.yaml";
        UMask = "0077";
        Restart = "no";
      };
    };
    systemd.services.fireactions-controller = {
      description = "Durable host generation/admission controller";
      wantedBy = [ "fireactions.target" ];
      path = [ runtime.lvm2 ];
      before = [ "fireactions-supervisor.service" "fireactions-manager.service" ];
      partOf = [ "fireactions.target" ];
      serviceConfig = {
        ExecStartPre = controllerPreflight;
        ExecStart = "${enforcement}/bin/fireactions-controller --config /run/fireactions-attachment/config.json";
        ExecStartPost = "${pkgs.coreutils}/bin/timeout 5 ${pkgs.bash}/bin/bash -c 'until test -S /run/fireactions-attachment/control.sock && test -f /run/fireactions-attachment/progress.json; do sleep 0.1; done'";
        KillMode = "control-group";
        UMask = "0077";
        Restart = "no";
        LimitNOFILE = 8192;
        MemoryMax = "2G";
        CPUQuota = "200%";
        TasksMax = 256;
        TimeoutStopSec = 5;
      };
    };
    systemd.services.fireactions-supervisor = {
      description = "Independent terminal supervisor and timed kernel permit renewal";
      wantedBy = [ "fireactions.target" ];
      requires = [ "fireactions-controller.service" ];
      after = [ "fireactions-controller.service" ];
      before = [ "fireactions-manager.service" ];
      partOf = [ "fireactions.target" ];
      path = [ pkgs.nftables pkgs.systemd ];
      serviceConfig = {
        ExecStart = "${enforcement}/bin/fireactions-runtime-supervisor --config /run/fireactions-attachment/config.json";
        ExecStopPost = "${pkgs.systemd}/bin/systemctl --no-block stop fireactions-manager.service fireactions-controller.service";
        UMask = "0077";
        Restart = "no";
        TimeoutStopSec = 5;
      };
    };
    # No automatic data-device formatting, pool creation or SSH credentials.
    # Exclusive lifetime spool lock makes a busy run fail without changing rows.
    # Timer never stops a live controller; effective reclaim needs an operator's
    # drained offline window. No provider credentials/network in this service.
    systemd.services.fireactions-evidence-prune = {
      description = "Offline exclusive-owner seven-day terminal evidence retention";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${enforcement}/bin/fireactions-evidence-prune --root /var/lib/fireactions/evidence";
        UMask = "0077";
        TimeoutStartSec = 60;
        MemoryMax = "256M";
        PrivateNetwork = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ "/var/lib/fireactions/evidence" ];
        NoNewPrivileges = true;
      };
    };
    systemd.timers.fireactions-evidence-prune = {
      wantedBy = [ "timers.target" ];
      timerConfig = { OnCalendar = "daily"; Persistent = true; RandomizedDelaySec = "15m"; };
    };
    services.openssh.enable = lib.mkDefault false;
  };
}
