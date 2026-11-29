#!/usr/bin/env bash
# Build ctgrind-vt: Valgrind 3.22.0 memcheck + checks for secret operands of
# variable-latency operations. Installs to $PREFIX (default /opt/ctgrind).
set -euo pipefail
PREFIX=${PREFIX:-/opt/ctgrind}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-$(mktemp -d)}
cd "$WORK"
if [ ! -d valgrind-3.22.0 ]; then
  curl -fsSLO https://sourceware.org/pub/valgrind/valgrind-3.22.0.tar.bz2 \
    || apt-get source valgrind   # Ubuntu 24.04 fallback (needs deb-src enabled)
  [ -f valgrind-3.22.0.tar.bz2 ] && tar xjf valgrind-3.22.0.tar.bz2
fi
cd valgrind-3.22.0
if ! grep -q "ctgrind-vt" memcheck/mc_translate.c; then patch -p1 < "$HERE/ctgrind-vt-valgrind-3.22.0.patch"; fi
./configure --prefix="$PREFIX" >/dev/null
make -j"$(nproc)" >/dev/null && make install >/dev/null
echo "Installed: $PREFIX/bin/valgrind  (try: --ct-vartime=default)"
