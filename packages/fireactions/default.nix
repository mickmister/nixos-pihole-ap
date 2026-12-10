{ lib, buildGo126Module, fetchFromGitHub }:

buildGo126Module rec {
  pname = "fireactions";
  version = "2.2.2-repository.1-lifecycle.2";
  src = fetchFromGitHub {
    owner = "hostinger";
    repo = "fireactions";
    rev = "c275dc49d283bd4c322f967ddd87e86c21bf0a28";
    hash = "sha256-x1e/n5aFkTlxJckqvY6g3TfQ4wZoZli2CHI5oF4VAe4=";
  };
  patches = [
    ./repository-registration.patch
    # Maintained source delta over c311f1e; no unpublished fork fetch required.
    ./lifecycle.patch
    # Upstream negative test otherwise waits on real link-local MMDS indefinitely.
    # Test-only timeout; no production changes and no excluded tests.
    ./bounded-mmds-test.patch
  ];
  vendorHash = "sha256-P+sNoa1OLsbmUy+FULUnu4/+TMO0E8dogzVKPP6FJ3E=";
  subPackages = [ "cmd/fireactions" ];
  ldflags = [
    "-s" "-w"
    "-X github.com/hostinger/fireactions.Version=${version}"
    "-X github.com/hostinger/fireactions.Commit=c311f1e+lifecycle-${builtins.substring 0 12 (builtins.hashFile "sha256" ./lifecycle.patch)}"
    "-X github.com/hostinger/fireactions.Date=1970-01-01T00:00:01Z"
  ];
  # Run every upstream package's tests, not only cmd/fireactions.
  checkPhase = ''
    runHook preCheck
    go test -timeout 120s ./...
    runHook postCheck
  '';
  meta = {
    description = "Firecracker-backed runners with repository registration and mandatory trusted attachment adapter";
    homepage = "https://github.com/hostinger/fireactions";
    license = lib.licenses.asl20;
    platforms = [ "x86_64-linux" ];
    mainProgram = "fireactions";
  };
}
