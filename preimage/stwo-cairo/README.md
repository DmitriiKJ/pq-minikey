# Stwo-Cairo, preimage relation

SHA-256 in plain Cairo ([src/hash.cairo](src/hash.cairo)). The minikey is a program
argument, the output is the private key and the transaction digest. Stwo is not
zero-knowledge, so this shows prover speed only.

```sh
./bench.sh
```

Prerequisites: Scarb 2.14.0 and `cairo-prove`, see [stwo-cairo](../../stwo-cairo/).
