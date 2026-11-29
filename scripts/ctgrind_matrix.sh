#!/usr/bin/env bash
# Run stock memcheck and ctgrind-vt over every tree x compiler x flag set.
# Needs ctgrind-vt (tools/ctgrind-vt/build.sh); set CTGRIND to its valgrind.
set -euo pipefail
cd "$(dirname "$0")/.."; V=${CTGRIND:-/opt/ctgrind/bin/valgrind}; T=third_party
./scripts/setup.sh >/dev/null; mkdir -p build
printf "%-13s %-6s %-24s %-7s %-7s %-7s %s\n" tree cc flags stock ct:dflt ct:all "where (ct:default)"
for t in vuln preclangover fixed; do for cc in gcc clang; do
  nv="-fno-vectorize"; [ $cc = gcc ] && nv="-fno-tree-vectorize"
  for f in "-O0" "-O1" "-O2" "-O3" "-Os" "-O2 $nv"; do
    rm -f build/ct; ./scripts/build_ct.sh $T/kyber-$t $cc "$f" build/ct 2>/dev/null || { echo "build failed: $t $cc $f"; continue; }
    n(){ grep -oE "ERROR SUMMARY: [0-9]+" | grep -oE "[0-9]+$"; }
    a=$($V build/ct 2>&1 | n); o=$($V --ct-vartime=default build/ct 2>&1); b=$(echo "$o" | n); c=$($V --ct-vartime=all build/ct 2>&1 | n)
    w=$(echo "$o" | grep -A1 -E "Variable-time|Conditional" | grep -oE "ref_[a-z_]+" | sort | uniq -c | awk '{printf "%s ",$2}' || true)
    printf "%-13s %-6s %-24s %-7s %-7s %-7s %s\n" $t $cc "$f" "$a" "$b" "$c" "$w"
  done; done; done
