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
# Fail closed on missing/wrong headers: if $OQS35/include does not
# exist, gcc -I silently ignores it and falls back to system
# OpenSSL 3.0 headers, which have no RFC 7250 RPK declarations
# (SSL_get0_peer_rpk, SSL_CTX_set_client_cert_type, ...) -- the
# CI failure this guards against. Require the real 3.5 headers.
if [ ! -f "$OQS35/include/openssl/ssl.h" ] || \
   ! grep -q "SSL_get0_peer_rpk" "$OQS35/include/openssl/ssl.h"; then
    echo "OpenSSL RPK headers not found under $OQS35/include" >&2
    echo "QAM_OPENSSL35 must point at a full 3.5.10 install prefix" >&2
    echo "(bin/ + lib64/ + include/), not a libs-only package dir" >&2
    exit 1
fi
gcc -O2 -Wall -o "$DIR/qam_tls_link" "$DIR/qam_tls_link.c" \
    -I"$OQS35/include" -L"$OQS35/lib64" -lssl -lcrypto -lm -lpthread \
    -Wl,-rpath,"$OQS35/lib64"
echo "built $DIR/qam_tls_link"
"$DIR/qam_tls_link" 2>&1 | head -1 || true
