#!/usr/bin/env bash
# Build liboqs, OpenSSL 3.5.10, oqs-provider, qam_tls_link, dag-gen
# into $PKG/{lib,openssl,bin} + app/qam_node/p2p/_tls_c/qam_tls_link[.exe]
# Runs on ubuntu-22.04 / windows-latest (Git Bash + MSVC env) / macos-latest (arm64).
set -euo pipefail
# Surface the failing command as a workflow annotation (readable via the
# public annotations API even without log access).
set -E
STAGE="init"
# Annotation to stderr, never stdout: run #7 Linux/macOS, find on a
# missing bin/ dir failed inside a process substitution, the ERR trap
# printed to stdout, and the annotation text was captured as a
# filename ("sort pollution") that copy_file then tried to copy.
trap 'echo "::error::build-deps failed stage=$STAGE line $LINENO: $BASH_COMMAND" >&2' ERR
# List matching files under dirs that exist; a missing dir (bin/ on
# unix, lib64/ vs lib/) is normal, not an error, and must not trip
# the ERR trap inside a process substitution.
list_libs() {  # list_libs <maxdepth> <name-pattern>... -- <dir>...
  local depth="$1"; shift
  local pats=() dirs=()
  while [ "$1" != "--" ]; do pats+=(-name "$1" -o); shift; done
  shift; unset 'pats[${#pats[@]}-1]'
  for d in "$@"; do [ -d "$d" ] && dirs+=("$d"); done
  [ "${#dirs[@]}" -eq 0 ] && return 0
  find "${dirs[@]}" -maxdepth "$depth" \( -type f -o -type l \) \
    \( "${pats[@]}" \) 2>/dev/null | sort || true
}
# Idempotent single-file copy (run #6): duplicate basenames across
# bin/+lib/ and install+build trees, symlink chains, and read-only
# destinations from earlier cp -a all killed plain cp -f/-L on at
# least one platform, and the || handler swallowed the annotation.
# Always: remove dest first, dereference, force writable, and on
# failure emit an ::error:: annotation naming src and dest.
copy_file() {
  local src="$1" destdir="$2" dest
  dest="$destdir/$(basename "$src")"
  mkdir -p "$destdir"
  rm -f "$dest"
  if ! cp -Lf "$src" "$dest"; then
    echo "::error::copy failed stage=$STAGE src=$src dest=$dest"
    ls -la "$(dirname "$src")" "$destdir" >&2 || true
    exit 1
  fi
  chmod u+w "$dest" || true
}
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
  # Git Bash ships GNU coreutils link.exe (/usr/bin/link) which
  # shadows MSVC link.exe in PATH order; OpenSSL's nmake then calls
  # the GNU hardlink tool and the link step dies (run #8). Put the
  # MSVC bin dir (where cl.exe lives, set up by msvc-dev-cmd) first
  # and verify link really is Microsoft's before building anything.
  CL_PATH="$(command -v cl || true)"
  [ -n "$CL_PATH" ] || { echo "::error::cl.exe not on PATH (msvc-dev-cmd step missing?)" >&2; exit 1; }
  MSVC_BIN="$(dirname "$CL_PATH")"
  export PATH="$MSVC_BIN:$PATH"
  hash -r
  # Deterministic check, no invoking link with a slash argument:
  # run #9, link already resolved to the MSVC dir, but Git Bash/MSYS
  # path conversion rewrites "/?" into a filesystem path, MSVC
  # link.exe then errors without printing "Microsoft", and the old
  # `link /? | grep Microsoft` guard false-positived on the correct
  # linker (annotation: "link resolves to .../MSVC/.../link, not
  # MSVC link.exe"). Git Bash also strips the .exe suffix in
  # `command -v` output, so compare against both spellings.
  LINK_PATH="$(command -v link || true)"
  if [ ! -x "$MSVC_BIN/link.exe" ] || \
     { [ "$LINK_PATH" != "$MSVC_BIN/link" ] && \
       [ "$LINK_PATH" != "$MSVC_BIN/link.exe" ]; }; then
    echo "::error::link resolves to $LINK_PATH, not $MSVC_BIN/link.exe" >&2
    exit 1
  fi
  echo "::notice::MSVC link: $LINK_PATH"
fi
mkdir -p "$PKG/lib" "$PKG/openssl/bin" "$PKG/openssl/lib64/ossl-modules" "$PKG/bin" build
EXE=""; SO="so"; [ "$RUNNER_OS" = "Windows" ] && { EXE=".exe"; SO="dll"; }
[ "$RUNNER_OS" = "macOS" ] && SO="dylib"

# ---- liboqs ----
STAGE="liboqs"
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
while IFS= read -r f; do [ -n "$f" ] && OQS_LIBS+=("$f"); done < <(
  list_libs 1 "*oqs*.$SO" "*oqs*.$SO.*" -- build/oqs-install/bin build/oqs-install/lib)
if [ "${#OQS_LIBS[@]}" -eq 0 ]; then
  echo "liboqs shared library not found under build/oqs-install; tree:" >&2
  find build/oqs-install -type f >&2
  exit 1
fi
# Copy one by one with -f: a single multi-source cp -L (run #4) dies on
# duplicate basenames across bin/ + lib/ and on symlink chains whose
# dereferenced targets collide; per-file forced copy cannot.
for f in "${OQS_LIBS[@]}"; do copy_file "$f" "$PKG/lib"; done
# Belt and braces: canonical loader name must exist on unix.
case "$RUNNER_OS" in
  Linux) [ -e "$PKG/lib/liboqs.so" ] || { rm -f "$PKG/lib/liboqs.so"; cp -Lf "${OQS_LIBS[0]}" "$PKG/lib/liboqs.so"; } ;;
  macOS) [ -e "$PKG/lib/liboqs.dylib" ] || { rm -f "$PKG/lib/liboqs.dylib"; cp -Lf "${OQS_LIBS[0]}" "$PKG/lib/liboqs.dylib"; } ;;
esac
echo "::notice::stage liboqs done: $(ls "$PKG/lib" | tr '\n' ' ')"
if [ "$RUNNER_OS" = "Windows" ]; then
  # oqsprovider.dll links against oqs.dll by name and liboqs-python
  # accepts oqs.dll or liboqs.dll under $OQS_INSTALL_PATH/lib; keep the
  # original name reachable from every dir Windows searches (PATH in
  # start.bat covers lib/, smoke/TLS helper do not set PATH).
  for f in "${OQS_LIBS[@]}"; do
    base="$(basename "$f")"
    copy_file "$f" "$PKG/bin"
    copy_file "$f" "$PKG/openssl/bin"
    copy_file "$f" "$PKG/openssl/lib64/ossl-modules"
    if [ "$base" != "liboqs.dll" ]; then
      rm -f "$PKG/lib/liboqs.dll"; cp -Lf "$f" "$PKG/lib/liboqs.dll"
    fi
  done
fi

# ---- OpenSSL 3.5.10 (ML-DSA-65 + X25519MLKEM768 + RFC7250 RPK) ----
STAGE="openssl"
curl -sfL "https://www.openssl.org/source/openssl-$OPENSSL_VER.tar.gz" | tar xz -C build
cd "build/openssl-$OPENSSL_VER"
case "$RUNNER_OS" in
  Windows) "$PERL" Configure VC-WIN64A no-asm --prefix="$ROOT/build/ossl-install" --openssldir="$ROOT/build/ossl-install/ssl" ;;
  macOS)   ./Configure darwin64-arm64-cc --prefix="$ROOT/build/ossl-install" --openssldir="$ROOT/build/ossl-install/ssl" ;;
  *)       ./Configure linux-x86_64 --prefix="$ROOT/build/ossl-install" --openssldir="$ROOT/build/ossl-install/ssl" ;;
esac
# Windows: nmake (MSVC); unix: make
# Separate lines, not &&: a failing first command in an && list
# suppresses the ERR trap, so run #6 Linux/macOS failures carried
# no ::error:: annotation naming the stage.
if [ "$RUNNER_OS" = "Windows" ]; then
  # no-asm above: NASM via choco was unverifiable (output suppressed)
  # and nmake died at run #7 with no readable log; asm speed is
  # irrelevant for the TLS helper. On failure, surface the log tail
  # as annotations (public API readable without log access).
  if ! nmake > "$ROOT/build/nmake.log" 2>&1; then
    tail -n 40 "$ROOT/build/nmake.log" | while IFS= read -r l; do
      echo "::error::nmake: ${l//%/%25}" >&2; done
    exit 1
  fi
  if ! nmake install_sw > "$ROOT/build/nmake-install.log" 2>&1; then
    tail -n 40 "$ROOT/build/nmake-install.log" | while IFS= read -r l; do
      echo "::error::nmake install_sw: ${l//%/%25}" >&2; done
    exit 1
  fi
else
  make -s -j4
  make -s install_sw
fi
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
  copy_file "$OPENSSL_APP" "$PKG/openssl/bin"
else
  echo "::warning::openssl app binary not found; continuing without it"
  ls build/ossl-install/bin >&2 || true
fi
# Normalize lib dir name to lib64 on every platform (node code expects
# lib64/). Per-file copy_file, not cp -a globs in an && list: cp -a
# preserved read-only modes that later cp -f (Windows DLL loop,
# run #6 line 130) could not overwrite, and && suppressed the trap.
STAGE="openssl-libcopy"
SSL_LIBS=()
while IFS= read -r f; do [ -n "$f" ] && SSL_LIBS+=("$f"); done < <(
  list_libs 1 "libssl*" "libcrypto*" -- build/ossl-install/lib64 build/ossl-install/lib)
if [ "${#SSL_LIBS[@]}" -eq 0 ]; then
  echo "::error::no libssl/libcrypto under build/ossl-install; tree follows"
  find build/ossl-install -maxdepth 2 >&2 || true
  exit 1
fi
for f in "${SSL_LIBS[@]}"; do copy_file "$f" "$PKG/openssl/lib64"; done
echo "::notice::openssl libs: $(ls "$PKG/openssl/lib64" | tr '\n' ' ')"
# Headers too: consumers rebuild qam_tls_link against $PKG/openssl
# (QAM_OPENSSL35), and without include/ gcc silently falls back to
# system OpenSSL 3.0 headers, which lack the RFC 7250 RPK
# declarations (SSL_get0_peer_rpk etc.) and break the Go helper
# build in CI. Ship the exact 3.5.10 headers the libs came from.
mkdir -p "$PKG/openssl/include/openssl"
for h in build/ossl-install/include/openssl/*.h; do
  copy_file "$h" "$PKG/openssl/include/openssl"
done
echo "::notice::openssl headers: $(ls "$PKG/openssl/include/openssl" | wc -l) files"
# Windows: DLL location varies (bin/, lib/, build root); search the
# whole install + build tree instead of assuming bin/ (run #5).
if [ "$RUNNER_OS" = "Windows" ]; then
  SSL_DLLS=()
  while IFS= read -r f; do [ -n "$f" ] && SSL_DLLS+=("$f"); done < <(
    list_libs 3 "libssl*.dll" "libcrypto*.dll" -- build/ossl-install "build/openssl-$OPENSSL_VER")
  if [ "${#SSL_DLLS[@]}" -eq 0 ]; then
    echo "::error::OpenSSL DLLs not found; tree follows"
    find build/ossl-install -type f >&2 || true
    exit 1
  fi
  # Dedupe by basename, install tree wins over build tree: the same
  # DLL exists in both, and copying the second over a read-only
  # first copy is what died at run #6 line 130.
  SEEN_DLLS=" "
  for f in "${SSL_DLLS[@]}"; do
    base="$(basename "$f")"
    case "$SEEN_DLLS" in *" $base "*) continue ;; esac
    SEEN_DLLS="$SEEN_DLLS$base "
    copy_file "$f" "$PKG/openssl/lib64"
    copy_file "$f" "$PKG/openssl/bin"
    copy_file "$f" "$PKG/bin"
  done
  echo "::notice::openssl DLLs: ${SSL_DLLS[*]}"
fi

echo "::notice::stage openssl done"
# ---- oqs-provider ----
STAGE="oqs-provider"
git clone -q --depth 1 -b "$OQSPROV_VER" https://github.com/open-quantum-safe/oqs-provider build/oqs-provider
cmake -S build/oqs-provider -B build/oqs-provider/build -GNinja \
  -DOPENSSL_ROOT_DIR="$ROOT/build/ossl-install" \
  -Dliboqs_DIR="$ROOT/build/oqs-install/lib/cmake/liboqs" \
  -DCMAKE_INSTALL_PREFIX="$ROOT/build/ossl-install"
cmake --build build/oqs-provider/build -j4
cmake --install build/oqs-provider/build
PROV_LIBS=()
while IFS= read -r f; do [ -n "$f" ] && PROV_LIBS+=("$f"); done < <(
  list_libs 4 "oqsprovider.*" -- build/ossl-install)
if [ "${#PROV_LIBS[@]}" -eq 0 ]; then
  echo "::error::oqsprovider module not found under build/ossl-install"
  find build/ossl-install -maxdepth 3 >&2 || true
  exit 1
fi
for f in "${PROV_LIBS[@]}"; do copy_file "$f" "$PKG/openssl/lib64/ossl-modules"; done

echo "::notice::stage oqs-provider done"
# ---- TLS helper + dag-gen ----
STAGE="tls-helper"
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
