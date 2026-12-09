#!/bin/bash
# Builds cairo-prove (Stwo-Cairo at the commit pq-p2pkh uses) and a Python environment with
# garaga into third_party/. Nothing is installed outside the repository.
#
# Prerequisites: Scarb 2.14.0 on PATH (asdf picks it up from stwo-cairo/.tool-versions),
# Python 3.11 or newer, rustup. Takes about 3 minutes.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$ROOT/third_party"
STWO_REV=d2108196
mkdir -p "$T" && cd "$T"

if [ ! -d stwo-cairo ]; then
  git clone -q https://github.com/starkware-libs/stwo-cairo.git
  git -C stwo-cairo checkout -q "$STWO_REV"
fi
(cd stwo-cairo/cairo-prove && RUSTFLAGS="-C target-cpu=native -C opt-level=3" cargo build --release)

[ -d venv ] || python3 -m venv venv
venv/bin/pip -q install garaga==2.0.0
echo "cairo-prove: $T/stwo-cairo/cairo-prove/target/release/cairo-prove"
