#!/usr/bin/env bash
# usage: build_dudect.sh <kyber-tree-dir> <cc> "<flags>" <out>   — fixed-vs-random timing harness
D=$(dirname "$0"); T=$1/ref; CC=$2; F=$3; O=$4
$CC $F -DKYBER_K=3 -I$T -o $O $D/dudect_dec.c $T/kem.c $T/indcpa.c $T/polyvec.c $T/poly.c $T/ntt.c $T/cbd.c $T/reduce.c $T/verify.c $T/symmetric-shake.c $T/fips202.c $T/randombytes.c -lm
