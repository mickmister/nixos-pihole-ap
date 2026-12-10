{ pkgs }:
# Exact imports used by the reviewed publisher's normalize_otlp and JSON path.
# This provides decoding, not an SDK/capture daemon or remote action activation.
pkgs.python3.withPackages (ps: [ ps.protobuf ps.opentelemetry-proto ])
