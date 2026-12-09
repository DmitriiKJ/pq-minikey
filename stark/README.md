# Hand-written STARK

A single AIR for the minikey relation on [Plonky3](https://github.com/Plonky3/Plonky3) 0.8:
KoalaBear field with a degree-4 extension, FRI, Poseidon2 Merkle trees. There is no virtual
machine: one row is one SHA-256 round or a third of a field multiplication.

## Running

```sh
cargo test -p minikey-stark --release
cargo run -p minikey-stark --release --bin bench                # full parameter sweep
cargo run -p minikey-stark --release --bin bench -- 11 3        # 11 runs at blowup 2^3
cargo run -p minikey-stark --release --bin breakdown            # what the proof bytes are
```

Only a Rust toolchain is needed. `TRACE=1` prints a span tree of the prover.

## Trace

One table of 1024 rows by 432 columns. Sections are stacked vertically and reuse the same
columns, so the width is that of the widest section.

| Rows | Section | Work per row |
|---|---|---|
| 0-64 | SHA-256 of the minikey | one round |
| 65-640 | `sk * G` | 64 windows of 4 bits; each is one point addition = 3 field multiplications, 3 rows per multiplication |
| 641 | canonical bits of `P.x`, `P.y` | |
| 642-771 | SHA-256 of the public key, 2 blocks | one round |
| 772-852 | RIPEMD-160 | one step of both lines |
| 1023 | transaction digest | |

Columns are a pool of 288 small digits and 144 registers holding small integers. A digit
column holds a bit, except that the first 260 hold a base-4 digit on the rows of the curve
section and on the SHA-256 finalisation rows. There are 1839 constraints of degree at most 5.

## Design choices

- **Constants cost no proof bytes.** Row selectors, round constants, padding and the
  table of points `k * 16^i * G` are 859 periodic columns. The verifier evaluates them
  itself; they are never committed or opened.
- **Non-native arithmetic.** Field elements of secp256k1 are 22 limbs of 12 bits. A
  multiplication `a * b = r (mod p)` is checked over the integers as
  `a * b + lin + 2^257 p = q * p`, limb by limb, with range-checked carries. Writing `p`
  as `16 x^21 - 256 x^2 - 977` (in `x = 2^12`) keeps the `q * p` term small and the
  carries at 18 bits.
- **No exceptional cases in point addition.** Windows run from the least significant
  digit, so the accumulator is `s * G` with `s < 16^i` when `d * 16^i * G` is added. The
  two points can never be equal, and they are opposite only when the total is `n`, which
  makes the constraints unsatisfiable. The curve arithmetic needs no discrete-log
  assumption, which matters against a quantum adversary.
- **Narrow rows.** Proof size is driven by the row width: 72% of the proof is the rows
  opened by FRI queries. Two steps brought the width from 1393 to 432:
  - Each multiplication is spread over three rows (witness digits, then two halves of the
    carry chain).
  - Values that only need a range check are stored as base-4 digits and not as bits:
    field elements, quotients and carries of the curve section, the coordinates of the
    result, and the SHA-256 digests. A column then covers two bits. The same columns hold
    bits on the hash rows, and one constraint covers both uses:
    `c (c - 1) (QROW (c - 2)(c - 3) + 1 - QROW) = 0`, with `QROW` a periodic selector. Its
    degree is 5, which the curve constraints needed anyway. The ranges are the same as
    with bits, so the overflow bounds of the arithmetic do not change.
- **Finalisation without a copy of the state.** The SHA-256 output is checked on the last
  round row against digits on the next row. The final state is `(a', a, b, c, e', e, f, g)`
  in terms of that round's variables, so the finalisation row keeps only `a'` and `e'` as
  bits and its other columns are free for the output digits.

## Tests

- Constraints hold on honest traces for both key lengths.
- Mutation test: 1750 corrupted cells across all sections, and each of the 26 public
  values, are rejected. A corrupted base-4 digit stays a valid digit, so it is the logic
  that rejects it and not the range check.
- A 2 or a 3 is rejected wherever a column must hold a bit, and a 4 everywhere (400 samples).
- A proof fails against another address, another transaction digest or another key length.
- The declared constraint degree and the set of columns read on the next row match what
  the constraints do.

These catch missing constraints. They are not a soundness proof, and the AIR has not been
audited.

## Parameter sweep

Apple M5 Max, 18 threads. 100 bits of conjectured soundness, 16 + 16 bits of grinding.
Times include witness generation and grinding.

| Blowup | Queries | Prove (ZK) | Proof (ZK) | Prove (no ZK) | Proof (no ZK) | Verify |
|---|---|---|---|---|---|---|
| 4 | 43 | 107 ms | 175 KB | 36 ms | 118 KB | 9 ms |
| 8 | 29 | 117 ms | 131 KB | 39 ms | 91 KB | 9 ms |
| 16 | 22 | 129 ms | 109 KB | 44 ms | 78 KB | 9 ms |
| 32 | 18 | 159 ms | 97 KB | 54 ms | 70 KB | 9 ms |
| 64 | 15 | 220 ms | 86 KB | 71 ms | 63 KB | 9 ms |

- **Single thread** (blowup 8): 304 ms with zero-knowledge, 134 ms without.
- **More grinding buys little.** Each query is worth 3 bits at blowup 8, so extra grinding
  before the queries replaces few of them: 20 bits give 28 queries and 127 KB with
  zero-knowledge at the same time, 24 bits give 26 queries and 118 KB but a prover two to
  three times slower. `QUERY_POW=24` in front of the benchmark command reproduces it.
- **Proven soundness.** The rows above reach only 58-60 bits of *proven* soundness. For
  100 proven bits (20 + 20 bits of grinding): 242-254 KB without zero-knowledge and
  350-428 KB with it, at 82-119 queries.
- **Quantum security** was not derived. The 100 bits are a classical estimate; see the
  top-level README.
- **Zero-knowledge costs about 40 KB** at blowup 8. Most of it is the quotient
  commitment, which the hiding scheme of the library makes about 22 KB larger; this was
  not investigated further.
- **Zero-knowledge parameters** (4 random codewords, 4 salt elements) are the library's
  example values and were not analysed.

## Known gaps

- The canonical-form check rejects a public key coordinate in the top 2^34 values below
  `p`. An honest key hits this with probability about 2^-222.
- `sk` is taken modulo the group order; only `sk = 0` and `sk = n` are rejected.
- The 144 registers are now a third of the width. Most hold the accumulator, lambda and
  `x3` on every row of a window; range checks by lookup (LogUp) would shrink the digit
  columns further.
