#!/bin/bash
# Proves and verifies the preimage relation with Ligero (Ligetron).
#
# Usage: bench.sh <guest dir> [packing]
#   guest dir: preimage/ligero (plain Rust compiled to WASM) or preimage/ligero-gadgets (SDK gadget)
#
# Needs the prover built by scripts/setup-ligero.sh
# (which also adds the nightly Rust target wasm32-wasip1).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
GUEST="$(cd "$1" && pwd)"
PACKING="${2:-2048}"
LIGERO="$ROOT/third_party/ligero-prover/build"

(cd "$GUEST" && cargo +nightly build --release --target wasm32-wasip1)
WASM="$(ls "$GUEST"/target/wasm32-wasip1/release/*.wasm)"

read -r MINIKEY _ SK < <(cd "$ROOT" && cargo run -q --release -p minikey-relation --example statement)
MSG="$(printf '42%.0s' {1..32})"
HIDDEN="$(printf 'x%.0s' $(seq ${#MINIKEY}))"

args() {
  echo "{\"program\":\"$WASM\",\"shader-path\":\"$LIGERO/shader\",\"packing\":$PACKING,\"private-indices\":[1],\"args\":[{\"str\":\"$1\"},{\"hex\":\"$SK\"},{\"hex\":\"$MSG\"}]}"
}

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"

# Runs a prover or verifier, prints its summary and fails unless it reports `true`.
run() {
  local out
  out="$(/usr/bin/time -l "$@" 2>&1)" || { echo "$out" | tail -5; echo "FAILED: $1 exited with an error" >&2; exit 1; }
  echo "$out" | grep -E "quadratic constraints|Final| real|maximum resident" | tail -4
  echo "$out" | grep -Eq "Final (prove result|Verify Result): +true" || { echo "FAILED: $1 did not accept" >&2; exit 1; }
}

echo "== prove (packing $PACKING)"
run "$LIGERO/webgpu_prover" "$(args "$MINIKEY")"
echo "proof size: $(wc -c < proof_data.gz) bytes"
echo "== verify (minikey hidden)"
run "$LIGERO/webgpu_verifier" "$(args "$HIDDEN")"

# The proof must not verify against another transaction digest.
OTHER_MSG="$(printf '43%.0s' {1..32})"
if "$LIGERO/webgpu_verifier" "$(args "$HIDDEN" | sed "s/$MSG/$OTHER_MSG/")" 2>&1 | grep -Eq "Final Verify Result: +true"; then
  echo "FAILED: proof verified against a different transaction digest" >&2
  exit 1
fi
echo "rejected with a different transaction digest: ok"
