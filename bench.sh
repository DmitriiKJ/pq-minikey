#!/bin/bash
# Runs the benchmarks. Each prover prints its own prove time, verify time and proof size.
#
# Usage: ./bench.sh [target ...]
#   targets: stark risc0 risc0-precompiles sp1 sp1-precompiles ligero ligero-gadgets stwo-cairo
#   no target: all of them, in that order
#
# Prerequisites per target are listed in the README of its directory.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
export PATH="$HOME/.risc0/bin:$HOME/.sp1/bin:$PATH"
ALL=(stark risc0 risc0-precompiles sp1 sp1-precompiles ligero ligero-gadgets stwo-cairo)
[ $# -eq 0 ] && set -- "${ALL[@]}"

for target in "$@"; do
  echo
  echo "=================== $target ==================="
  case "$target" in
    stark)
      (cd "$ROOT" && cargo run -p minikey-stark --release --bin bench -- 11 3) ;;
    risc0 | risc0-precompiles)
      (cd "$ROOT/$target" && RISC0_DEV_MODE=0 cargo run --release) ;;
    sp1 | sp1-precompiles)
      (cd "$ROOT/$target" && SP1_PROVER=cpu cargo run --release --bin minikey-script && rm -f proof.bin) ;;
    ligero)
      "$ROOT/ligero/bench.sh" "$ROOT/ligero" 32768 ;;
    ligero-gadgets)
      "$ROOT/ligero/bench.sh" "$ROOT/ligero-gadgets" 8192 ;;
    stwo-cairo)
      "$ROOT/stwo-cairo/bench.sh" ;;
    *)
      echo "unknown target: $target (expected one of: ${ALL[*]})" >&2
      exit 1 ;;
  esac
done
