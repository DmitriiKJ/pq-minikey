# SP1 with the SHA-256 precompile, preimage relation

The same guest as [sp1](../sp1/) with `sha2` patched to the accelerated fork. The cycle
count halves; the proving time stays at the fixed cost of SP1.

```sh
SP1_PROVER=cpu cargo run --release --bin minikey-script
```

Prerequisites: see [sp1](../../sp1/).
