#!/bin/bash
# Runs the benchmarks. Each prover prints its own prove time, verify time and proof size.
#
# Usage: ./bench.sh [target ...]
#   targets: stark risc0 risc0-precompiles sp1 sp1-precompiles ligero ligero-gadgets stwo-cairo
#   The same names with the prefix preimage/ (for example preimage/stark) run the preimage
#   relation, where the private key is public; "preimage" alone runs all of those.
#   preimage/voleith (VOLE-in-the-head) exists for the preimage relation only.
#   no target: all targets of the full relation, in the order above
#
# Prerequisites per target are listed in the README of its directory.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
export PATH="$HOME/.risc0/bin:$HOME/.sp1/bin:$PATH"
ALL=(stark risc0 risc0-precompiles sp1 sp1-precompiles ligero ligero-gadgets stwo-cairo)
[ $# -eq 0 ] && set -- "${ALL[@]}"

# Expand "preimage" into every target of the preimage relation.
TARGETS=()
for target in "$@"; do
  if [ "$target" = preimage ]; then
    for t in "${ALL[@]}"; do TARGETS+=("preimage/$t"); done
    TARGETS+=("preimage/voleith")
  else
    TARGETS+=("$target")
  fi
done

for target in "${TARGETS[@]}"; do
  echo
  echo "=================== $target ==================="
  case "$target" in
    stark)
      (cd "$ROOT" && cargo run -p minikey-stark --release --bin bench -- 11 3) ;;
    preimage/stark)
      (cd "$ROOT" && cargo run -p minikey-preimage-stark --release --bin bench -- 11 3) ;;
    preimage/voleith)
      (cd "$ROOT" && cargo run -p minikey-preimage-voleith --release --bin bench -- 11) ;;
    risc0 | risc0-precompiles | preimage/risc0 | preimage/risc0-precompiles)
      (cd "$ROOT/$target" && RISC0_DEV_MODE=0 cargo run --release) ;;
    sp1 | sp1-precompiles | preimage/sp1 | preimage/sp1-precompiles)
      (cd "$ROOT/$target" && SP1_PROVER=cpu cargo run --release --bin minikey-script && rm -f proof.bin) ;;
    ligero)
      "$ROOT/ligero/bench.sh" "$ROOT/ligero" 32768 ;;
    ligero-gadgets)
      "$ROOT/ligero/bench.sh" "$ROOT/ligero-gadgets" 8192 ;;
    preimage/ligero)
      "$ROOT/preimage/ligero/bench.sh" "$ROOT/preimage/ligero" 2048 ;;
    preimage/ligero-gadgets)
      "$ROOT/preimage/ligero/bench.sh" "$ROOT/preimage/ligero-gadgets" 2048 ;;
    stwo-cairo | preimage/stwo-cairo)
      "$ROOT/$target/bench.sh" ;;
    *)
      echo "unknown target: $target (expected one of: ${ALL[*]}, optionally prefixed with preimage/)" >&2
      exit 1 ;;
  esac
done
