#!/usr/bin/env bash
# Fetch the six PQC libraries at the exact commits used for the published results.
set -euo pipefail
cd "$(dirname "$0")/.."; mkdir -p third_party/pqc; cd third_party/pqc
# optional arguments: only fetch the named libraries (e.g. setup_pqc.sh dilithium)
want_one(){ for w in $ONLY; do [ "$w" = "$1" ] && return 0; done; return 1; }
ONLY="$*"
pin(){ [ -n "$ONLY" ] && ! want_one "$2" && return 0; [ -d "$2" ] || git clone -q "https://github.com/$1.git" "$2"; git -C "$2" checkout -q "$3"; echo "$2 @ $3"; }
pin pq-crystals/dilithium     dilithium    d35ba3fe5449bee3e6d43e1f296c3ca818bd36be
pin sphincs/sphincsplus       sphincsplus  7ec789ace6874d875f4bb84cb61b81155398167e
pin PQClean/PQClean           PQClean      0586a824fc0d49df0b6b6e9179d8d15d06d0974f
pin pq-code-package/mlkem-native mlkem-native 4d69d6b0358e678e3a694ea1bb8404a41770f68e
pin pq-code-package/mldsa-native mldsa-native c1c5e23180c04415ff285b7c3304159772dead04
pin pq-code-package/slhdsa-c  slhdsa-c     47451432bb04faf8217ffe8a961a75b542bf88e8
