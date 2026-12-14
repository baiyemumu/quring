#!/usr/bin/env bash
# Build qam_tls_link against the locally built OpenSSL 3.5.10
# Set QAM_OPENSSL35 to an OpenSSL 3.5.10 install prefix with
# ML-DSA-65, X25519MLKEM768, RFC 7250 RPK and oqs-provider support.
# Never use a system OpenSSL without those features.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
OQS35="${QAM_OPENSSL35:-/opt/openssl-3.5.10}"
if [ ! -x "$OQS35/bin/openssl" ]; then
    echo "OpenSSL 3.5.10 not found at $OQS35 (set QAM_OPENSSL35)" >&2
    exit 1
fi
gcc -O2 -Wall -o "$DIR/qam_tls_link" "$DIR/qam_tls_link.c" \
    -I"$OQS35/include" -L"$OQS35/lib64" -lssl -lcrypto -lm -lpthread \
    -Wl,-rpath,"$OQS35/lib64"
echo "built $DIR/qam_tls_link"
"$DIR/qam_tls_link" 2>&1 | head -1 || true
