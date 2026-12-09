# RISC Zero with the SHA-256 precompile, preimage relation

The same guest as [risc0](../risc0/) with `sha2` patched to the accelerated fork. Both
fit the smallest segment (2^16 cycles), so the proving time is the same.

```sh
RISC0_DEV_MODE=0 cargo run --release
```

Prerequisites: see [risc0](../../risc0/).
