# RISC Zero with precompiles

The same guest as [risc0](../risc0/), with `sha2`, `k256` and `crypto-bigint` patched to
RISC Zero's accelerated forks (see `methods/guest/Cargo.toml`). RIPEMD-160 has no
precompile and runs as ordinary guest code.

## Prerequisites

- Rust toolchain
- [RISC Zero toolchain](https://dev.risczero.com/api/zkvm/install) 3.x (`rzup install`)

## Running

```sh
RISC0_DEV_MODE=0 cargo run --release
```
