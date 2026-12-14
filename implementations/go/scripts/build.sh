#!/bin/bash
# Build / test helper for qam-node-go.
# Usage: ./scripts/build.sh [test|build|vet|clean]
#   test  (default): go vet + go test ./...
#   build:           go build ./...
#   vet:             go vet ./...
#   clean:           go clean -cache -testcache (rarely needed)
#
# liboqs location: OQS_ROOT (default $HOME/_oqs; liboqs 0.16.0).
# The script derives
# CGO_CFLAGS / CGO_LDFLAGS from it; no absolute path is baked into any
# Go source file. Override OQS_ROOT to point at a different liboqs install.
# Go toolchain: PATH, or $HOME/.local/go/bin if present.
# If `go` is already on PATH, that is used instead.
set -euo pipefail
cd "$(dirname "$0")/.."

if command -v go >/dev/null 2>&1; then
  GO=go
elif [ -x "$HOME/.local/go/bin/go" ]; then
  GO="$HOME/.local/go/bin/go"
else
  echo "error: no go toolchain found (PATH or \$HOME/.local/go/bin/go)" >&2
  exit 1
fi

OQS_ROOT="${OQS_ROOT:-$HOME/_oqs}"
if [ ! -f "$OQS_ROOT/include/oqs/oqs.h" ]; then
  echo "error: liboqs headers not found under OQS_ROOT=$OQS_ROOT" >&2
  echo "set OQS_ROOT to the liboqs install prefix (headers in \$OQS_ROOT/include/oqs/)" >&2
  exit 1
fi
if [ ! -f "$OQS_ROOT/lib/liboqs.so" ] && [ ! -f "$OQS_ROOT/lib/liboqs.so.0.16.0" ]; then
  echo "error: liboqs shared library not found under OQS_ROOT=$OQS_ROOT/lib" >&2
  exit 1
fi

export CGO_ENABLED=1
export CGO_CFLAGS="-I$OQS_ROOT/include"
# -Wl,-rpath bakes the liboqs location into the binary so test binaries
# and qam-node run without LD_LIBRARY_PATH.
export CGO_LDFLAGS="-L$OQS_ROOT/lib -Wl,-rpath,$OQS_ROOT/lib"
export LD_LIBRARY_PATH="$OQS_ROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

echo "go: $($GO version)"
echo "OQS_ROOT: $OQS_ROOT"

# TLS helper (Stage 4): build internal/p2p/_tls_c/qam_tls_link against
# the locally built OpenSSL 3.5.10 (default path in _tls_c/build.sh,
# override with QAM_OPENSSL35). The TLS tests fail closed without it,
# so a missing OpenSSL install is a warning, not a silent pass — but
# it must not break the whole build on machines that never run TLS.
if [ -x "${QAM_OPENSSL35:-/opt/openssl-3.5.10}/bin/openssl" ]; then
  bash internal/p2p/_tls_c/build.sh
else
  echo "warning: OpenSSL 3.5.10 not found; TLS helper not built (TLS tests will fail closed)" >&2
fi

cmd="${1:-test}"
case "$cmd" in
  test)
    "$GO" vet ./...
    "$GO" test ./...
    ;;
  build)
    "$GO" build ./...
    ;;
  vet)
    "$GO" vet ./...
    ;;
  clean)
    "$GO" clean -cache -testcache
    ;;
  *)
    echo "usage: $0 [test|build|vet|clean]" >&2
    exit 1
    ;;
esac
