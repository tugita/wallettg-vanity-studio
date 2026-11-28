#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
COMMON='-DV7_SPECIAL_U1 -DV9_ED_COMB -DV10_PACKED_NIELS'
for mode in reference rotate8 rotate8-bool rotate8-preload rotate8-preload-bool rotate8-full rotate8-lb5 rotate8-lb6; do
 flags="$COMMON"
 case "$mode" in
  reference) flags="$flags -DV8_REG_RING16 -DV11_SHA_BOOLEAN";;
  rotate8) flags="$flags -DV12_ROTATE8";;
  rotate8-bool) flags="$flags -DV12_ROTATE8 -DV11_SHA_BOOLEAN";;
  rotate8-preload) flags="$flags -DV12_ROTATE8 -DV12_SCHED_PRELOAD";;
  rotate8-preload-bool) flags="$flags -DV12_ROTATE8 -DV12_SCHED_PRELOAD -DV11_SHA_BOOLEAN";;
  rotate8-full) flags="$flags -DV12_ROTATE8 -DV12_ROTATE8_FULL";;
  rotate8-full-bool) flags="$flags -DV12_ROTATE8 -DV12_ROTATE8_FULL -DV11_SHA_BOOLEAN";;
  rotate8-lb5|rotate8-lb6) flags="$flags -DV12_ROTATE8 -DV11_SHA_BOOLEAN";;
 esac
 echo "[CPU] $mode"
 g++ -O2 -std=c++17 $flags regression.cpp -o /tmp/wallettg_v12_regression
 /tmp/wallettg_v12_regression
 if [[ "$mode" != 'reference' ]]; then
  g++ -O2 -std=c++17 $flags v12_sha512_crosscheck.cpp -o /tmp/wallettg_v12_sha512
  /tmp/wallettg_v12_sha512
 fi
done
