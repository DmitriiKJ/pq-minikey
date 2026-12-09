# Stwo-Cairo

The relation as a Cairo executable, proven with
[Stwo](https://github.com/starkware-libs/stwo-cairo). SHA-256 and RIPEMD-160 are plain
Cairo ([src/hash.cairo](src/hash.cairo)); the scalar multiplication is
[garaga](https://github.com/keep-starknet-strange/garaga)'s `msm_g1`, which checks a
prover-supplied hint. The minikey and the hint are program arguments, the output is `h160`
and the transaction digest.

Stwo is not zero-knowledge, so this row shows prover speed only.

## Prerequisites

- Scarb 2.14.0 (`asdf install scarb 2.14.0`, or the
  [installer](https://docs.swmansion.com/scarb/download.html))
- `cairo-prove` and the `garaga` Python package, built by
  [scripts/setup-stwo.sh](../scripts/setup-stwo.sh)

Scarb 2.15 does not work: it did not finish compiling garaga in 30 minutes of CPU time.
The versions here are the pair pq-p2pkh uses.

## Running

```sh
./bench.sh
```

The prover writes JSON only (19 MB). Counting 4 bytes per field element and 32 per hash,
the same proof is about 2 MB; that includes the program bytecode, which is public memory.
