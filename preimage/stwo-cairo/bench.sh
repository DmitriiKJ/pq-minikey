#!/bin/bash
# Proves and verifies the preimage relation with Stwo-Cairo.
#
# Needs Scarb 2.14.0 on PATH and cairo-prove, built by scripts/setup-stwo.sh. Override its
# location with CAIRO_PROVE.
set -euo pipefail
cd "$(dirname "$0")"
ROOT="$(cd ../.. && pwd)"
PROVE="${CAIRO_PROVE:-$ROOT/third_party/stwo-cairo/cairo-prove/target/release/cairo-prove}"

read -r MINIKEY _ SK < <(cd "$ROOT" && cargo run -q --release -p minikey-relation --example statement)
MSG="$(printf '42%.0s' {1..32})"
python3 gen_args.py "$MINIKEY" "$MSG" args.json

scarb build

# The program's first two outputs are the private key as (low, high) 128-bit halves; they
# must match the reference.
OUTPUT="$(scarb execute --arguments-file args.json --print-program-output)"
GOT="$(echo "$OUTPUT" | grep -A2 "Program output" | tail -2 | tr '\n' ' ')"
WANT="$(python3 -c "sk = int('$SK', 16); print(sk & (2**128 - 1), sk >> 128, end=' ')")"
if [ "$GOT" != "$WANT" ]; then
  echo "FAILED: program output $GOT, expected private key $WANT" >&2
  exit 1
fi
echo "program output matches private key $SK"

echo "== prove"
/usr/bin/time -l "$PROVE" prove target/dev/minikey_preimage.executable.json proof.json --arguments-file args.json 2>&1 \
  | grep -E "completed| real|maximum resident"
echo "proof size (JSON): $(wc -c < proof.json) bytes"
echo "== verify"
VERIFY="$(/usr/bin/time -l "$PROVE" verify proof.json 2>&1)" || { echo "$VERIFY" | tail -5; echo "FAILED: verification" >&2; exit 1; }
echo "$VERIFY" | grep -E "successful| real|maximum resident"
echo "$VERIFY" | grep -q "Verification successful" || { echo "FAILED: verification" >&2; exit 1; }
rm -f proof.json args.json
