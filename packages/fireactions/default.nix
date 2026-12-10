{ lib, buildGo126Module, fetchFromGitHub }:

buildGo126Module rec {
  pname = "fireactions";
  version = "2.2.2-repository.1";
  src = fetchFromGitHub {
    owner = "hostinger";
    repo = "fireactions";
    rev = "c275dc49d283bd4c322f967ddd87e86c21bf0a28";
    hash = "sha256-x1e/n5aFkTlxJckqvY6g3TfQ4wZoZli2CHI5oF4VAe4=";
  };
  patches = [
    ./repository-registration.patch
    # Upstream negative test otherwise waits on real link-local MMDS indefinitely.
    # Test-only timeout; no production changes and no excluded tests.
    ./bounded-mmds-test.patch
  ];
  vendorHash = "sha256-P+sNoa1OLsbmUy+FULUnu4/+TMO0E8dogzVKPP6FJ3E=";
  subPackages = [ "cmd/fireactions" ];
  ldflags = [
    "-s" "-w"
    "-X github.com/hostinger/fireactions.Version=${version}"
    "-X github.com/hostinger/fireactions.Commit=c311f1e4ebf9d5d3a3221a4d1e7c61129b22ee73"
    "-X github.com/hostinger/fireactions.Date=1970-01-01T00:00:01Z"
  ];
  # Run every upstream package's tests, not only cmd/fireactions.
  checkPhase = ''
    runHook preCheck
    go test -timeout 120s ./...
    runHook postCheck
  '';
  meta = {
    description = "Firecracker-backed GitHub Actions runners, with reviewed repository registration";
    homepage = "https://github.com/hostinger/fireactions";
    license = lib.licenses.asl20;
    platforms = [ "x86_64-linux" ];
    mainProgram = "fireactions";
  };
}
