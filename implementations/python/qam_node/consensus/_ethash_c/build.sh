#!/bin/bash
# Build libqam_ethash.so from borrowed libethash (ethereum/ethash, GPL-3.0).
# libethash sources are NOT vendored in this repo (license hygiene: QAM
# code is Apache-2.0). Point LIBETHASH_SRC at an upstream checkout:
#   git clone --depth 1 https://github.com/ethereum/ethash /tmp/ethash_upstream
#   LIBETHASH_SRC=/tmp/ethash_upstream/src/libethash bash build.sh
# Output: ../libqam_ethash.so (loaded by qam_node.consensus.ethash_c).
set -eu
cd "$(dirname "$0")"
SRC="${LIBETHASH_SRC:-/tmp/ethash_upstream/src/libethash}"
for f in ethash.h internal.h internal.c sha3.c io.c io_posix.c; do
    [ -f "$SRC/$f" ] || { echo "missing libethash source: $SRC/$f" >&2; exit 1; }
done
cc -O3 -fPIC -shared -I"$SRC" qam_ethash.c "$SRC/internal.c" "$SRC/sha3.c" \
   "$SRC/io.c" "$SRC/io_posix.c" -o ../libqam_ethash.so -lm
echo "built ../libqam_ethash.so from $SRC"
