#!/usr/bin/env bash
# usage: build_ct.sh <kyber-tree-dir> <cc> "<flags>" <out>   — Valgrind taint harness
D=$(dirname "$0"); T=$1/ref; CC=$2; F=$3; O=$4
$CC $F -g -DKYBER_K=3 -I$T -o $O $D/ct_harness.c $T/kem.c $T/indcpa.c $T/polyvec.c $T/poly.c $T/ntt.c $T/cbd.c $T/reduce.c $T/verify.c $T/symmetric-shake.c $T/fips202.c $T/randombytes.c
