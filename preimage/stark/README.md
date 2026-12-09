# Hand-written STARK, preimage relation

An AIR for one SHA-256 compression whose output is public: `sk = SHA256(minikey)`.

- **Trace:** 128 rows by 218 columns. Rows 0..64 are the rounds, row 64 holds the last
  `a` and `e` with the carries of the final addition, the last row carries the
  transaction digest.
- **Columns:** 176 bits (the working variables `a, b, e, f`, the schedule word, carries)
  and 42 registers of 16-bit limbs (`c, d, g, h`, the values of Maj and Ch, and the
  message-schedule accumulators).
- **Maj and Ch across two rows.** They need the bits of `c` and `g`, which are the `b`
  and `f` of the previous row. So the constraint for the next row's Maj and Ch reads the
  bits of both rows and stores the two values in registers, and `c` and `g` are never
  kept as bits. That takes 64 columns off the table.
- **Constraints:** 492, of degree at most 4. The minikey bytes are free witness in the
  first schedule words; the padding and the length (30 or 22 bytes) are fixed by periodic
  columns, so the length is part of the statement.
- **Output:** the last round row checks `IV + final state = sk` against the public values,
  so the digest is never stored in the trace.

The schedule constraints are those of the [full AIR](../../stark/), and the
STARK configuration (KoalaBear, Poseidon2, FRI) is imported from it.

## Running

```sh
cargo run -p minikey-preimage-stark --release --bin bench -- 11 3   # runs, log2 of blowup
cargo test -p minikey-preimage-stark --release
```

The tests check the constraints on honest traces, corrupt cells of every region and
expect a rejection, and check that a wrong `sk`, `msg` or length does not verify.

## Parameter sweep

100 bits of conjectured soundness, 16 + 16 bits of grinding.

| Blowup | Queries | Prove (ZK) | Proof (ZK) | Prove (no ZK) | Proof (no ZK) | Verify |
|---|---|---|---|---|---|---|
| 4 | 43 | 9 ms | 91 KB | 6 ms | 61 KB | 2 ms |
| 8 | 29 | 11 ms | 71 KB | 5 ms | 48 KB | 2 ms |
| 16 | 22 | 14 ms | 59 KB | 6 ms | 42 KB | 2 ms |
| 32 | 18 | 17 ms | 53 KB | 8 ms | 38 KB | 2 ms |
| 64 | 15 | 24 ms | 49 KB | 11 ms | 35 KB | 2 ms |

With 20 bits of grinding before the queries (`QUERY_POW=20` in front of the command):
blowup 64 takes 14 queries, 47 KB and 29 ms with zero-knowledge, 33 KB without.

`cargo run -p minikey-preimage-stark --release --bin breakdown` prints what the proof is
made of.
