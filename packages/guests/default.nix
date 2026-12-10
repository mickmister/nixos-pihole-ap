{ pkgs, nixpkgs, system, fireactions }:
let
  telemetryPython = import ../observability-python.nix { inherit pkgs; };
  mkGuest = profile:
    let
      guest = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [ ../../modules/fireactions/boot-check.nix ({ lib, config, ... }: {
          system.stateVersion = "25.11";
          networking.hostName = "fireactions-${profile}";
          networking.useDHCP = false;
          networking.useNetworkd = false;
          # The SDK's kernel ip= config owns eth0; userspace must not flush it.
          networking.interfaces = { };
          networking.firewall.enable = false;
          services.openssh.enable = false;
          boot.loader.grub.enable = false;
          boot.initrd.enable = false;
          boot.kernel.enable = false;
          fileSystems."/" = { device = "/dev/vda"; fsType = "ext4"; };
          users.groups.runner = { };
          users.users.runner = {
            isNormalUser = true;
            group = "runner";
            home = "/opt/runner";
            createHome = true;
          };
          environment.systemPackages = with pkgs; [
            fireactions github-runner bash coreutils curl cacert gitMinimal
            iproute2 jq
          ] ++ [ telemetryPython ] ++ lib.optionals (profile != "fixture") [ pkgs.nodejs pkgs.gnumake pkgs.gcc ];
          # FA deliberately supplies a fixed FHS PATH to run.sh. Populate its
          # command seam without an Ubuntu base or mutable remote downloads.
          system.activationScripts.fireactions-layout = lib.stringAfter [ "users" ] ''
            mkdir -p /bin /usr/bin /usr/local/bin /opt/runner /opt/fireactions/hooks
            ln -sfn ${config.system.path}/bin/* /usr/local/bin/
            ln -sfn ${pkgs.bash}/bin/bash /bin/bash
            ln -sfn ${pkgs.bash}/bin/bash /bin/sh
            ln -sfn ${pkgs.coreutils}/bin/env /usr/bin/env
            ln -sfn ${fireactions}/bin/fireactions /usr/bin/fireactions
            ln -sfn ${pkgs.systemd}/bin/systemctl /usr/bin/systemctl
            ln -sfn ${runnerStart} /opt/runner/run.sh
            ln -sfn ${helperHook} /opt/fireactions/hooks/job-started
            chown runner:runner /opt/runner
          '';
          systemd.services.fireactions-agent = {
            description = "Packaged FireActions guest agent (MMDS v2 / VSOCK 9001)";
            wantedBy = [ "multi-user.target" ];
            after = [ "network.target" ];
            path = [ pkgs.systemd ];
            serviceConfig = {
              ExecStart = if profile == "fixture" then "${fixtureAgent}" else "${fireactions}/bin/fireactions agent --log-level=info";
              Restart = "on-failure";
              RestartSec = 5;
            };
          };
          # T09 installs a real hook at this fixed path and writes the runner's
          # .env BEFORE run.sh. No echo/placeholder hook is acceptance evidence.
          environment.etc."fireactions/guest-contract.json".text = builtins.toJSON {
            version = 1; inherit profile;
            hook = "/opt/fireactions/hooks/job-started";
            runnerEnv = "/opt/runner/.env";
            runnerRoot = "/opt/runner";
            fixtureAcceptance = "same-helper-controlled-denial; actual Firecracker and runner hook timing require runtime proof";
          };
          environment.variables.SSL_CERT_FILE = "/etc/ssl/certs/ca-certificates.crt";
          systemd.tmpfiles.rules = [ "d /opt/fireactions/hooks 0755 root root -" ];
          documentation.enable = false;
        }) ];
      };
      helperSource = ../../tools/guest-admission;
      helperHook = pkgs.writeShellScript "fireactions-job-started" ''
        exec ${pkgs.python3}/bin/python3 ${helperSource}/helper.py
      '';
      fixtureAgent = pkgs.writeShellScript "fireactions-fixture-agent" ''
        exec ${pkgs.python3}/bin/python3 ${helperSource}/fixture.py
      '';
      runnerStart = pkgs.writeShellScript "fireactions-runner-start" ''
        set -eu
        host="$(${pkgs.python3}/bin/python3 ${helperSource}/startup.py)"
        export RUNNER_ROOT=/opt/runner
        export ACTIONS_RUNNER_HOOK_JOB_STARTED=/opt/fireactions/hooks/job-started
        export HTTP_PROXY="http://$host:3128" HTTPS_PROXY="http://$host:3128"
        export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY" NO_PROXY= no_proxy=
        export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
        exec ${pkgs.github-runner}/bin/run.sh "$@"
      '';
      root = pkgs.runCommand "fireactions-${profile}-root" { } ''
        mkdir -p $out/sbin $out/etc $out/dev $out/proc $out/sys $out/run $out/tmp $out/var $out/nix/store
        ln -s ${guest.config.system.build.toplevel}/init $out/sbin/init
        ln -s ${guest.config.system.build.toplevel} $out/nixos-system
      '';
    in pkgs.dockerTools.buildImage {
      name = "fireactions-${profile}";
      tag = "nix";
      created = "1970-01-01T00:00:01Z";
      copyToRoot = root;
      config = {
        Entrypoint = [ "/sbin/init" ];
        Labels = {
          "org.opencontainers.image.title" = "FireActions ${profile} NixOS rootfs";
          "io.fireactions.validation" = "build-only; boot and fixture acceptance pending";
        };
      };
    };
in {
  guest-fixture = mkGuest "fixture";
  guest-development = mkGuest "development";
  guest-assistant = mkGuest "assistant";
}
