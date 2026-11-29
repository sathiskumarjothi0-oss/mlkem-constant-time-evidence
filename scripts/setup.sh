#!/usr/bin/env bash
# Fetch the Kyber reference code at the three commits used in the experiments.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p third_party
[ -d third_party/kyber ] || git clone https://github.com/pq-crystals/kyber.git third_party/kyber
cd third_party/kyber
for spec in "kyber-vuln 4ecce06" "kyber-preclangover 11d00ff" "kyber-fixed 3edd5af"; do
  set -- $spec
  [ -d ../$1 ] || git worktree add -q ../$1 $2
done
echo "kyber-vuln         = 4ecce06 (before the KyberSlash fixes, still has /KYBER_Q)"
echo "kyber-preclangover = 11d00ff (KyberSlash fixed, before the Clangover fix)"
echo "kyber-fixed        = 3edd5af (current main at time of testing)"
