# Ligero, native gadgets

The relation written against the Ligero SDK: SHA-256 and the secp256k1 field arithmetic
are the SDK's field-level circuits, and only RIPEMD-160 is ordinary WebAssembly. This
gives 636 thousand constraints against 55 million for the [plain Rust guest](../ligero/).

The fixed-base multiplication `sk * G` is written in the guest on top of the SDK's field
elements instead of calling the SDK's `scalar_mul_generator`:

- the scalar is cut into 7-bit windows and one table entry per window is added up;
- the table (`build.rs`) carries offsets that cancel over the whole sum, so no entry and
  no partial sum is the point at infinity;
- that allows the plain chord formula for every addition, without the SDK's handling of
  infinity and of opposite points. One extra constraint proves that no addition had two
  points with the same x coordinate.

The SDK's multiplication (8-bit windows, complete additions) gives 752 thousand
constraints, a 2.5 s prover and a 4.6 MB proof for the same guest.

Prerequisites are the same as for [ligero](../ligero/).

## Running

```sh
../ligero/bench.sh .
```
