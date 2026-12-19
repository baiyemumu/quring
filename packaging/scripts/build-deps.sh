#!/usr/bin/env bash
# Build liboqs, OpenSSL 3.5.10, oqs-provider, qam_tls_link, dag-gen
# into $PKG/{lib,openssl,bin} + app/qam_node/p2p/_tls_c/qam_tls_link[.exe]
# Runs on ubuntu-22.04 / windows-latest (Git Bash + MSVC env) / macos-latest (arm64).
set -euo pipefail
# Surface the failing command as a workflow annotation (readable via the
# public annotations API even without log access).
set -E
trap 'echo "::error::build-deps failed at line $LINENO: $BASH_COMMAND"' ERR
PKG="${PKG:?}"; ROOT="$PWD"
# liboqs >=0.16 removed SPHINCS+; oqs-provider 0.9.0 still references it
# (undeclared-identifier build failure). 0.12.0 is the release aligned
# with liboqs 0.16.0 -- force it regardless of the workflow env value.
OQSPROV_VER="0.12.0"
# Windows: Git Bash ships an MSYS perl that breaks OpenSSL Configure;
# Strawberry Perl (installed by the workflow) must win, as must NASM.
if [ "$RUNNER_OS" = "Windows" ]; then
  export PATH="/c/Strawberry/perl/bin:/c/Program Files/NASM:$PATH"
  PERL="/c/Strawberry/perl/bin/perl.exe"
  [ -x "$PERL" ] || { echo "Strawberry perl not found at $PERL" >&2; exit 1; }
fi
mkdir -p "$PKG/lib" "$PKG/openssl/bin" "$PKG/openssl/lib64/ossl-modules" "$PKG/bin" build
EXE=""; SO="so"; [ "$RUNNER_OS" = "Windows" ] && { EXE=".exe"; SO="dll"; }
[ "$RUNNER_OS" = "macOS" ] && SO="dylib"

# ---- liboqs ----
git clone -q --depth 1 -b "$LIBOQS_VER" https://github.com/open-quantum-safe/liboqs build/liboqs
# Windows/MSVC: upstream requires WINDOWS_EXPORT_ALL_SYMBOLS or oqs.dll
# exports nothing usable; the DLL is named oqs.dll (no lib prefix) and
# installs to bin/, unlike liboqs.so/.dylib in lib/ on unix.
OQS_CMAKE_EXTRA=()
[ "$RUNNER_OS" = "Windows" ] && OQS_CMAKE_EXTRA=(-DCMAKE_WINDOWS_EXPORT_ALL_SYMBOLS=TRUE)
cmake -S build/liboqs -B build/liboqs/build -GNinja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON ${OQS_CMAKE_EXTRA[@]+"${OQS_CMAKE_EXTRA[@]}"} \
  -DCMAKE_INSTALL_PREFIX="$ROOT/build/oqs-install"
cmake --build build/liboqs/build -j4
cmake --install build/liboqs/build
# Copy whatever shared-lib name the platform produced (oqs.dll /
# liboqs.dll / liboqs.so* / liboqs*.dylib) from bin/ or lib/.
# Include symlinks: on unix the canonical liboqs.so / liboqs.dylib that
# liboqs-python loads is a symlink to the versioned real file; copying
# only regular files (run #3) left the package without that name and the
# node could not boot. cp -L dereferences so every name lands as a file.
OQS_LIBS=()
while IFS= read -r f; do OQS_LIBS+=("$f"); done < <(
  find build/oqs-install/bin build/oqs-install/lib -maxdepth 1 \
    \( -type f -o -type l \) \
    \( -name "*oqs*.$SO" -o -name "*oqs*.$SO.*" \) 2>/dev/null | sort)
if [ "${#OQS_LIBS[@]}" -eq 0 ]; then
  echo "liboqs shared library not found under build/oqs-install; tree:" >&2
  find build/oqs-install -type f >&2
  exit 1
fi
# Copy one by one with -f: a single multi-source cp -L (run #4) dies on
# duplicate basenames across bin/ + lib/ and on symlink chains whose
# dereferenced targets collide; per-file forced copy cannot.
for f in "${OQS_LIBS[@]}"; do
  dest="$PKG/lib/$(basename "$f")"
  rm -f "$dest"
  cp -L "$f" "$dest" && chmod u+w "$dest" || {
    echo "liboqs copy failed for $f; install tree:" >&2
    find build/oqs-install -maxdepth 2 >&2 || true
    exit 1
  }
done
# Belt and braces: canonical loader name must exist on unix.
case "$RUNNER_OS" in
  Linux) [ -e "$PKG/lib/liboqs.so" ] || cp -Lf "${OQS_LIBS[0]}" "$PKG/lib/liboqs.so" ;;
  macOS) [ -e "$PKG/lib/liboqs.dylib" ] || cp -Lf "${OQS_LIBS[0]}" "$PKG/lib/liboqs.dylib" ;;
esac
echo "::notice::stage liboqs done: $(ls "$PKG/lib" | tr '\n' ' ')"
if [ "$RUNNER_OS" = "Windows" ]; then
  # oqsprovider.dll links against oqs.dll by name and liboqs-python
  # accepts oqs.dll or liboqs.dll under $OQS_INSTALL_PATH/lib; keep the
  # original name reachable from every dir Windows searches (PATH in
  # start.bat covers lib/, smoke/TLS helper do not set PATH).
  for f in "${OQS_LIBS[@]}"; do
    base="$(basename "$f")"
    cp "$f" "$PKG/bin/$base"
    cp "$f" "$PKG/openssl/bin/$base"
    cp "$f" "$PKG/openssl/lib64/ossl-modules/$base"
    [ "$base" != "liboqs.dll" ] && cp "$f" "$PKG/lib/liboqs.dll"
  done
fi

# ---- OpenSSL 3.5.10 (ML-DSA-65 + X25519MLKEM768 + RFC7250 RPK) ----
curl -sL "https://www.openssl.org/source/openssl-$OPENSSL_VER.tar.gz" | tar xz -C build
cd "build/openssl-$OPENSSL_VER"
case "$RUNNER_OS" in
  Windows) "$PERL" Configure VC-WIN64A --prefix="$ROOT/build/ossl-install" --openssldir="$ROOT/build/ossl-install/ssl" ;;
  macOS)   ./Configure darwin64-arm64-cc --prefix="$ROOT/build/ossl-install" --openssldir="$ROOT/build/ossl-install/ssl" ;;
  *)       ./Configure linux-x86_64 --prefix="$ROOT/build/ossl-install" --openssldir="$ROOT/build/ossl-install/ssl" ;;
esac
# Windows: nmake (MSVC); unix: make
if [ "$RUNNER_OS" = "Windows" ]; then nmake -s && nmake -s install_sw; else make -s -j4 && make -s install_sw; fi
cd "$ROOT"
# install_sw does not install the openssl app on Windows (run #4:
# ossl-install/bin/openssl.exe missing); it stays in apps/. The node
# only needs lib64 + modules, so a missing app binary is a warning,
# never a build failure.
OPENSSL_APP=""
for cand in "build/ossl-install/bin/openssl$EXE" \
            "build/openssl-$OPENSSL_VER/apps/openssl$EXE"; do
  [ -f "$cand" ] && { OPENSSL_APP="$cand"; break; }
done
if [ -n "$OPENSSL_APP" ]; then
  cp -f "$OPENSSL_APP" "$PKG/openssl/bin/"
else
  echo "::warning::openssl app binary not found; continuing without it"
  ls build/ossl-install/bin >&2 || true
fi
# Normalize lib dir name to lib64 on every platform (node code expects lib64/)
for d in lib64 lib; do
  [ -d "build/ossl-install/$d" ] && cp -a "build/ossl-install/$d"/libssl* "$PKG/openssl/lib64/" \
    && cp -a "build/ossl-install/$d"/libcrypto* "$PKG/openssl/lib64/" && break
done
# Windows: DLL location varies (bin/, lib/, build root); search the
# whole install + build tree instead of assuming bin/ (run #5).
if [ "$RUNNER_OS" = "Windows" ]; then
  SSL_DLLS=()
  while IFS= read -r f; do SSL_DLLS+=("$f"); done < <(
    find build/ossl-install "build/openssl-$OPENSSL_VER" -maxdepth 3 -type f \
      \( -name "libssl*.dll" -o -name "libcrypto*.dll" \) 2>/dev/null | sort -u)
  if [ "${#SSL_DLLS[@]}" -eq 0 ]; then
    echo "::error::OpenSSL DLLs not found; tree follows"
    find build/ossl-install -type f >&2 || true
    exit 1
  fi
  for f in "${SSL_DLLS[@]}"; do
    cp -f "$f" "$PKG/openssl/lib64/"
    cp -f "$f" "$PKG/openssl/bin/"
    cp -f "$f" "$PKG/bin/"
  done
  echo "::notice::openssl DLLs: ${SSL_DLLS[*]}"
fi

echo "::notice::stage openssl done"
# ---- oqs-provider ----
git clone -q --depth 1 -b "$OQSPROV_VER" https://github.com/open-quantum-safe/oqs-provider build/oqs-provider
cmake -S build/oqs-provider -B build/oqs-provider/build -GNinja \
  -DOPENSSL_ROOT_DIR="$ROOT/build/ossl-install" \
  -Dliboqs_DIR="$ROOT/build/oqs-install/lib/cmake/liboqs" \
  -DCMAKE_INSTALL_PREFIX="$ROOT/build/ossl-install"
cmake --build build/oqs-provider/build -j4
cmake --install build/oqs-provider/build
find build/ossl-install -name "oqsprovider.*" -exec cp {} "$PKG/openssl/lib64/ossl-modules/" \;

echo "::notice::stage oqs-provider done"
# ---- TLS helper + dag-gen ----
TLS_C="implementations/python/qam_node/p2p/_tls_c/qam_tls_link.c"
DAG_C="packaging/dag-gen.c"
if [ "$RUNNER_OS" = "Windows" ]; then
  cl -O2 -Ibuild/ossl-install/include "$TLS_C" -Fe"$PKG/bin/qam_tls_link.exe" \
     -link -LIBPATH:build/ossl-install/lib libssl.lib libcrypto.lib ws2_32.lib
  cl -O2 "$DAG_C" -Fe"$PKG/bin/dag-gen.exe"
else
  cc -O2 -o "$PKG/bin/qam_tls_link" "$TLS_C" -Ibuild/ossl-install/include \
     -L"$PKG/openssl/lib64" -lssl -lcrypto -lm -lpthread \
     -Wl,-rpath,'$ORIGIN/../../openssl/lib64' 2>/dev/null \
  || cc -O2 -o "$PKG/bin/qam_tls_link" "$TLS_C" -Ibuild/ossl-install/include \
     -L"$PKG/openssl/lib64" -lssl -lcrypto -lm -lpthread
  cc -O3 -o "$PKG/bin/dag-gen" "$DAG_C" -lpthread
fi
echo "deps built for $RUNNER_OS -> $PKG"
