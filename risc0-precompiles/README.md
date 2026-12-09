# RISC Zero with precompiles

The relation of [risc0](../risc0/) written against RISC Zero's precompiles:

- SHA-256 through the patched `sha2` crate;
- `sk * G` through the point-addition precompile of `risc0-bigint2`. The multiplication is
  fixed-base: the guest sums the points `2^i * G` over the set bits of `sk`, taken from a
  table that `methods/guest/build.rs` computes at build time. That is about 128 additions
  and no doublings, and the result is already affine;
- RIPEMD-160 has no precompile and runs as ordinary guest code.

The guest executes about 52 K cycles (77 K with paging) and fits a 2^17 segment. The
number of additions is the number of set bits of `sk`, so the cycle count depends on the
secret, but the proof only shows the segment size, and leaving 2^17 would take a key with
more than about 240 set bits out of 256. Patching `k256` to the accelerated fork and calling the shared `derive` function
instead takes 159 K cycles, a 2^18 segment and twice the proving time.

## Prerequisites

- Rust toolchain
- [RISC Zero toolchain](https://dev.risczero.com/api/zkvm/install) 3.x (`rzup install`)

## Running

```sh
RISC0_DEV_MODE=0 cargo run --release
```
