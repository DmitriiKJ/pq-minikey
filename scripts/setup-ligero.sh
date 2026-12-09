#!/bin/bash
# Builds the Ligero prover and its dependencies (Dawn, wabt) into third_party/.
# Nothing is installed outside the repository and no sudo is needed.
#
# Prerequisites (macOS): brew install cmake ninja gmp mpfr libomp llvm boost protobuf openssl
# Takes about 15 minutes; most of it is Dawn.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$ROOT/third_party"
P="$T/prefix"
LIGERO_REV=4b1cdef1bfdf4497fb3e38170db4541fba3f6c12
DAWN_REV=cec4482eccee45696a7c0019e750c77f101ced04
mkdir -p "$T" && cd "$T"

if [ ! -d dawn ]; then
  git clone -q https://dawn.googlesource.com/dawn
  git -C dawn checkout -q "$DAWN_REV"
fi
cmake -S dawn -B dawn/release -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$P" \
  -DDAWN_FETCH_DEPENDENCIES=ON -DDAWN_BUILD_MONOLITHIC_LIBRARY=STATIC -DDAWN_ENABLE_INSTALL=ON \
  -DDAWN_BUILD_SAMPLES=OFF -DDAWN_BUILD_TESTS=OFF -DTINT_BUILD_TESTS=OFF
ninja -C dawn/release install

[ -d wabt ] || git clone -q --recurse-submodules https://github.com/WebAssembly/wabt.git
cmake -S wabt -B wabt/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$P" \
  -DCMAKE_CXX_COMPILER=clang++ -DBUILD_TESTS=OFF
ninja -C wabt/build install

if [ ! -d ligero-prover ]; then
  git clone -q https://github.com/ligeroinc/ligero-prover.git
  git -C ligero-prover checkout -q "$LIGERO_REV"
fi
cmake -S ligero-prover -B ligero-prover/build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$P"
ninja -C ligero-prover/build

rustup toolchain install nightly --profile minimal
rustup +nightly target add wasm32-wasip1
echo "Ligero prover: $T/ligero-prover/build/webgpu_prover"
