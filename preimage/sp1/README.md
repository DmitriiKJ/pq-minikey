# SP1, preimage relation

The guest hashes the minikey with the `sha2` crate and commits the digest and the
transaction digest. No precompiles.

```sh
SP1_PROVER=cpu cargo run --release --bin minikey-script
```

Prerequisites: see [sp1](../../sp1/).
