#!/bin/sh
# Validates the access model in challenge_leak.py against a lackey trace of the real poly_challenge.
set -e
R=${PQC_ROOT:-../../third_party}/dilithium/ref; D=$(mktemp -d)
gcc -O2 -DDILITHIUM_MODE=2 -I$R harness.c $R/poly.c $R/ntt.c $R/reduce.c $R/rounding.c $R/fips202.c $R/symmetric-shake.c -o $D/h -no-pie
for s in 1 2 3 7; do
  valgrind --tool=lackey --trace-mem=yes $D/h $s 2>$D/t.txt >$D/o.txt
  python3 check_trace.py $D/t.txt $D/o.txt $(head -1 $D/o.txt | cut -d' ' -f2) 39
done
