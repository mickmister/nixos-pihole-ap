{ pkgs }:
let
  source = ../../lib;
  telemetryPython = import ../../packages/observability-python.nix { inherit pkgs; };
in pkgs.runCommand "fireactions-enforcement-runtime" { nativeBuildInputs = [ pkgs.makeWrapper ]; } ''
  mkdir -p $out/lib $out/bin $out/tools
  cp ${../../tools/evidence_transport.py} $out/tools/evidence_transport.py
  cp -r ${source}/fireactions_runtime ${source}/fireactions_policy $out/lib/
  cp -r ${source}/fireactions_evidence $out/lib/
  # Actual locked executables/trust retained in the standalone closure as well
  # as the host. --gh remains explicit; no submission/auth defaults are added.
  ln -s ${pkgs.gh}/bin/gh $out/bin/gh
  ln -s ${pkgs.awscli2}/bin/aws $out/bin/aws
  mkdir -p $out/etc/ssl/certs
  ln -s ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt $out/etc/ssl/certs/ca-bundle.crt
  ln -s ${telemetryPython}/bin/python3 $out/bin/fireactions-observability-python
  makeWrapper ${pkgs.python3}/bin/python3 $out/bin/fireactions-policy-credential \
    --set PYTHONPATH $out/lib --add-flags '-m fireactions_policy.credential'
  makeWrapper ${pkgs.python3}/bin/python3 $out/bin/fireactions-controller \
    --set PYTHONPATH $out/lib --add-flags '-m fireactions_runtime.server'
  makeWrapper ${pkgs.python3}/bin/python3 $out/bin/fireactions-runtime-supervisor \
    --set PYTHONPATH $out/lib --add-flags '-m fireactions_runtime.supervisor'
  makeWrapper ${pkgs.python3}/bin/python3 $out/bin/fireactions-control \
    --set PYTHONPATH $out/lib --add-flags ${../../tools/runtime-enforcement/control.py}
  # Preserve the tools/<group>/../../lib layout used by the standalone CLIs.
  cp -r ${../../tools/guest-evidence} $out/tools/guest-evidence
  cp -r ${../../tools/policy-proposals} $out/tools/policy-proposals
  cp -r ${../../tools/guest-admission} $out/tools/guest-admission
  for spec in 'fireactions-evidence-report guest-evidence/report.py' \
              'fireactions-evidence-upload guest-evidence/upload.py' \
              'fireactions-policy-propose policy-proposals/propose.py' \
              'fireactions-guest-admit guest-admission/helper.py' \
              'fireactions-evidence-storage guest-evidence/storage.py' \
              'fireactions-evidence-prune guest-evidence/prune.py'; do
    read -r name script <<< "$spec"
    makeWrapper ${pkgs.python3}/bin/python3 "$out/bin/$name" \
      --set PYTHONPATH $out/lib \
      --set SSL_CERT_FILE ${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt \
      --add-flags "$out/tools/$script"
  done
  # Collector is the mandatory host adapter/library, not a separate listener.
  ${pkgs.python3}/bin/python3 -c "import sys; sys.path.insert(0, '$out/lib'); import fireactions_evidence.runtime"
  $out/bin/fireactions-policy-propose --help >/dev/null
  $out/bin/fireactions-evidence-report --help >/dev/null
''
