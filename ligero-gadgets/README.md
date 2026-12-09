# Ligero, native gadgets

The relation written against the Ligero SDK: SHA-256 and the secp256k1 fixed-base
multiplication are the SDK's field-level circuits, and only RIPEMD-160 is ordinary
WebAssembly. This gives 752 thousand constraints against 55 million for the
[plain Rust guest](../ligero/).

Prerequisites are the same as for [ligero](../ligero/).

## Running

```sh
../ligero/bench.sh .
```
