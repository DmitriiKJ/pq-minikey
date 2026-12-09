# SP1

The reference relation as an SP1 guest, with no precompiles.
[sp1-precompiles](../sp1-precompiles/) is the same guest with accelerated `sha2` and `k256`.

## Prerequisites

- Rust toolchain
- [SP1 toolchain](https://docs.succinct.xyz/docs/sp1/getting-started/install) 6.x (`sp1up`)

## Running

```sh
SP1_PROVER=cpu cargo run --release --bin minikey-script
```

Prints the cycle count, proving time, verification time and proof size. The proof is the
core STARK proof, with no recursion or wrapping.
