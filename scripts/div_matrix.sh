#!/usr/bin/env bash
# Experiment 1: count DIV/IDIV instructions in poly_tomsg / poly_compress (Kyber768).
cd "$(dirname "$0")/.."; T=third_party
printf "%-6s %-6s %-4s %-22s %-22s\n" tree cc opt poly_tomsg_div poly_compress_div
for tree in vuln fixed; do for cc in gcc clang; do for opt in O0 O1 O2 O3 Os; do
  $cc -$opt -DKYBER_K=3 -c $T/kyber-$tree/ref/poly.c -I $T/kyber-$tree/ref -o /tmp/p.o 2>/dev/null
  cnt(){ objdump -d --no-show-raw-insn /tmp/p.o | awk "/<pqcrystals_kyber768_ref_$1>:/{f=1;next} /^\$/{f=0} f" | grep -cE '\sdiv|\sidiv'; }
  printf "%-6s %-6s %-4s %-22s %-22s\n" $tree $cc $opt "$(cnt poly_tomsg)" "$(cnt poly_compress)"
done; done; done
