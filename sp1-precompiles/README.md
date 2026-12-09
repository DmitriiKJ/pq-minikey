# SP1 with precompiles

The same guest as [sp1](../sp1/), with `sha2` and `k256` patched to Succinct's accelerated
forks (see `Cargo.toml`). RIPEMD-160 has no precompile and runs as ordinary guest code.

The precompiles cut the cycle count from 818 K to 28 K but not the proving time: at this
size SP1's cost is fixed, and the extra precompile tables make the proof larger.

## Prerequisites

- Rust toolchain
- [SP1 toolchain](https://docs.succinct.xyz/docs/sp1/getting-started/install) 6.x (`sp1up`)

## Running

```sh
SP1_PROVER=cpu cargo run --release --bin minikey-script
```
