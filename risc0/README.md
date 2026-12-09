# RISC Zero

The reference relation as a RISC Zero guest, with no precompiles.
[risc0-precompiles](../risc0-precompiles/) is the same guest with accelerated `sha2` and
`k256`.

## Prerequisites

- Rust toolchain
- [RISC Zero toolchain](https://dev.risczero.com/api/zkvm/install) 3.x (`rzup install`)

## Running

```sh
RISC0_DEV_MODE=0 cargo run --release
```

Prints the proving time, cycle count, verification time and receipt size.
