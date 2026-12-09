# Ligero, plain Rust

The reference relation compiled to WebAssembly and proven with
[Ligero](https://github.com/ligeroinc/ligero-prover) (Ligetron). `k256`, `sha2` and
`ripemd` run instruction by instruction, which gives 55 million constraints.
[ligero-gadgets](../ligero-gadgets/) uses the SDK's native circuits instead.

The minikey is a private argument: the verifier runs with it replaced by `x` characters.

## Prerequisites

- Rust nightly with the `wasm32-wasip1` target
- The Ligero prover, built by [scripts/setup-ligero.sh](../scripts/setup-ligero.sh)
  (macOS: `brew install cmake ninja gmp mpfr libomp llvm boost protobuf openssl` first)
- A GPU with Metal, Vulkan or DX12

## Running

```sh
./bench.sh . 32768             # this guest
./bench.sh ../ligero-gadgets   # the gadget guest
```

The second argument is the packing size, which sets the proof size. 32768 was the best of
the values tried for this guest; at the default 8192 the proof is 99 MB.

## Note for guest code

The VM cannot branch on witness values: a comparison of a private byte followed by a
conditional jump aborts the prover. Keep control flow independent of the minikey.
