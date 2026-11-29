#!/usr/bin/env bash
# Reproduce every experiment. Output goes to results-local/ (the published results/ stay untouched).
# Requirements: x86-64 Linux, gcc, clang, objdump, valgrind (+ valgrind headers), taskset.
# Timing tests take a while (12 runs x 200,000 decapsulations). Set N to change the sample count.
set -euo pipefail
cd "$(dirname "$0")/.."; S=scripts; T=third_party; O=results-local; N=${N:-200000}; CPU=${CPU:-1}
mkdir -p $O/samples build
$S/setup.sh >/dev/null
{ echo "Date: $(date -u)"; grep -m1 'model name' /proc/cpuinfo; echo "family $(grep -m1 'cpu family' /proc/cpuinfo|awk '{print $4}') model $(grep -m1 '^model\s' /proc/cpuinfo|awk '{print $3}')";
  gcc --version|head -1; clang --version|head -1; valgrind --version; } > $O/environment.txt

echo "[1/4] DIV instruction matrix";  $S/div_matrix.sh | tee $O/div_matrix.txt

echo "[2/4] IDIV latency on this CPU"
gcc -O2 $S/div_latency.c -o build/div_latency && taskset -c $CPU build/div_latency > $O/div_latency.csv

echo "[3/4] Valgrind taint matrix"
printf "%-13s %-6s %-20s %-8s %s\n" tree cc flags errors functions > $O/valgrind_matrix.txt
for t in preclangover fixed; do for cc in gcc clang; do
  nv="-fno-vectorize"; [ $cc = gcc ] && nv="-fno-tree-vectorize"   # gcc spells it differently
  for f in "-O1" "-O2" "-O3" "-Os" "-O2 $nv"; do
  rm -f build/ct
  $S/build_ct.sh $T/kyber-$t $cc "$f" build/ct || { echo "build failed: $t $cc $f"; continue; }
  out=$(valgrind build/ct 2>&1); e=$(echo "$out"|grep -oE "ERROR SUMMARY: [0-9]+"|grep -oE "[0-9]+$" || true)
  fn=$(echo "$out"|grep -A2 "uninitialised"|grep -oE "ref_[a-z_]+"|sort -u|tr '\n' ' ' || true)
  printf "%-13s %-6s %-20s %-8s %s\n" $t $cc "$f" "$e" "$fn" | tee -a $O/valgrind_matrix.txt
done; done; done
$S/build_ct.sh $T/kyber-vuln gcc "-Os" build/ct_kyberslash && valgrind build/ct_kyberslash 2>&1 | grep "ERROR SUMMARY" | tee $O/valgrind_vuln_gcc_Os.txt

echo "[4/4] dudect-style timing tests (N=$N per run, 3 runs each)"
$S/build_dudect.sh $T/kyber-preclangover clang "-Os" build/clangover_Os
$S/build_dudect.sh $T/kyber-fixed        clang "-Os" build/fixed_clang_Os
$S/build_dudect.sh $T/kyber-vuln         gcc   "-Os" build/kyberslash_gcc_Os
$S/build_dudect.sh $T/kyber-fixed        gcc   "-Os" build/fixed_gcc_Os
: > $O/dudect_results.txt
for r in 1 2 3; do
  echo "clangover clang -Os: $(taskset -c $CPU build/clangover_Os $N $O/samples/clangover_clang_Os_run$r.csv)"
  echo "fixed clang -Os:     $(taskset -c $CPU build/fixed_clang_Os $N $O/samples/fixed_clang_Os_run$r.csv)"
  echo "kyberslash gcc -Os:  $(taskset -c $CPU build/kyberslash_gcc_Os $N $O/samples/kyberslash_gcc_Os_run$r.csv)"
  echo "fixed gcc -Os:       $(taskset -c $CPU build/fixed_gcc_Os $N $O/samples/fixed_gcc_Os_run$r.csv)"
done | tee -a $O/dudect_results.txt
echo "Done. Results in $O/"
