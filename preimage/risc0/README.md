# RISC Zero, preimage relation

The guest hashes the minikey with the `sha2` crate and commits the digest and the
transaction digest. No precompiles.

```sh
RISC0_DEV_MODE=0 cargo run --release
```

Prerequisites: see [risc0](../../risc0/).
