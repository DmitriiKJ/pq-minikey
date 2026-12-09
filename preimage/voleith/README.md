# VOLE-in-the-head prover, preimage relation

A zero-knowledge proof that the prover knows `minikey` with `sk = SHA256(minikey)`, for a
public `sk`, bound to the transaction digest `msg`. Same statement and binding as
[the hand-written STARK](../stark/). It is built on VOLE-in-the-head (VOLEitH), the
technique of the FAEST signature, with QuickSilver-style constraints. Everything is
hash-based (AES-128, BLAKE3), so it is post-quantum in the same sense as FAEST.

**Research prototype, not audited.**

## How it works

1. **Commit.** The prover builds `tau` GGM trees of `2^(128/tau)` leaves, commits to
   every leaf with BLAKE3 and expands every leaf seed with AES-CTR. Summing the leaves
   gives one small VOLE per tree, and the trees are glued into one VOLE over GF(2^128):
   for every committed bit `u_j` the prover holds a tag `v_j`, and the verifier will
   hold `q_j = v_j + u_j * Delta`.
2. **Consistency.** A masked universal hash (two polynomial hashes over GF(2^128))
   shows that all trees carry the same random string. This is the "VOLE check" of FAEST.
3. **Witness.** The prover sends `witness XOR u`, which turns the random committed bits
   into the witness bits.
4. **Constraints.** The SHA-256 constraints have degree at most `dmax` in the committed
   bits. A random challenge batches them into one polynomial identity in `Delta`. The
   prover sends `dmax` masked coefficients.
5. **Open.** `Delta` is derived from the transcript, and `sk`, `msg`, the minikey length
   and the parameters were absorbed into it first. The prover opens every leaf except
   leaf `Delta_i` of each tree. The verifier recomputes its `q_j` and checks the identity.

Proof size is about `tau` bits per committed bit, plus 2 KB of tree openings. So there
are two levers: the number of trees (time against size) and the number of committed bits.

## The circuit: fewer committed bits

A plain QuickSilver circuit commits one bit per AND gate, which is 22.4 K bits for one
SHA-256 block. Here every wire is tracked as a polynomial in the committed bits. A new
bit is committed only when a product would go above the degree budget `dmax`
([circuit.rs](src/circuit.rs)):

- **Ch and Maj** are never committed. They have degree 2.
- **Carries** stay uncommitted up to degree `carry_cap`.
- **Sums.** The sums `d + T1` and `T1 + T2` and each schedule word are committed. The
  carry is then rewritten as `z ^ x ^ y`, which is linear.
- **The last rounds are free.** The public `sk` fixes the last four values of `a` and
  `e` (`H = sk - IV`). Those rounds end in constraints against constants, and the
  feed-forward addition costs nothing.

At `dmax = 6, carry_cap = 3` the circuit has 11.5 K committed bits, about half of a plain
circuit. The same code runs in three backends ([backends.rs](src/backends.rs)):

- the clear-text witness,
- the prover, where wires are polynomials in `Delta`,
- the verifier, where wires are values at `Delta`.

## Parameters

| Setting | Trees | Leaves per tree | Degree | Note |
|---|---|---|---|---|
| `Params::FAST` | 16 | 2^8 | 6 | Fastest. Same tree shape as FAEST-128f. |
| `Params::SMALL` | 11 | 2^11 to 2^12 | 6 | Smaller proof, slower. Same tree shape as FAEST-128s. |

Both set `Delta` to 128 bits. The bench also runs 8 and 22 trees, and the plain degree-3
circuit as a reference.

## Results

Apple M4 Pro (10 performance + 4 efficiency cores), Rust 1.97.1, 30-character minikey,
medians of 11 runs after one warm-up, all 14 threads unless noted.

| Trees | Leaves per tree | Degree | Committed bits | Prove | Verify | Proof |
|---|---|---|---|---|---|---|
| 22 | 2^6 | 6 | 11 498 | 4.6 ms | 2.4 ms | 36.1 KB |
| 16 (`FAST`) | 2^8 | 6 | 11 498 | 6.9 ms | 4.5 ms | 26.9 KB |
| 11 (`SMALL`) | 2^12 | 6 | 11 498 | 31.5 ms | 28.9 ms | 19.1 KB |
| 10 | 2^13 | 6 | 11 498 | 61.5 ms | 60.3 ms | 17.6 KB |
| 8 | 2^16 | 6 | 11 498 | 417 ms | 418 ms | 14.5 KB |
| 6 | 2^22 | 6 | 11 498 | 18.2 s | 19.5 s | 11.4 KB¹ |
| 16, plain circuit | 2^8 | 3 | 22 431 | 9.0 ms | 6.6 ms | 47.6 KB |

¹ Median of 3 runs, peak memory 27 GB; run with `bench -- 3 6,6,3`.

On the same machine the zero-knowledge STARK of [preimage/stark](../stark/) takes 15 ms
to prove and 2.0 ms to verify, with a 69 KB proof (blowup 8, 100 bits conjectured).
On one thread, 16 trees take 24.8 ms to prove.

Proof sizes are the length of `Proof::to_bytes`. More trees means fewer leaves per tree:
the prover expands `tau * 2^(128/tau)` leaves, so time falls quickly with `tau` while the
proof grows linearly with it.

**Sanity check.** Galois's Schmivitz, an unreleased VOLEitH prover, reports 49.9 KB and
17.7 ms on one M2 Max core for a full SHA-256 block at 128 bits. The plain degree-3 row
has the same circuit size and gives 47.6 KB.

## Running

```sh
cargo test -p minikey-preimage-voleith --release
cargo run -p minikey-preimage-voleith --release --bin bench -- 11            # runs
cargo run -p minikey-preimage-voleith --release --bin bench -- 11 16,6,3     # trees,degree,carry cap
RAYON_NUM_THREADS=1 cargo run -p minikey-preimage-voleith --release --bin bench -- 11
../../bench.sh preimage/voleith
```

No RUSTFLAGS are needed. On x86-64, carry-less multiplication is detected at run time.
Apple Silicon always has PMULL.

The tests ([tests/soundness.rs](tests/soundness.rs)) check that:

- the circuit agrees with the reference relation on random 22- and 30-character minikeys, and rejects a wrong `sk`,
- honest proofs verify, for both parameter sets and both lengths,
- a proof does not verify for another `msg`, `sk`, minikey length or parameter set,
- every committed bit is constrained: flipping any single bit breaks a constraint,
- the verifier rejects proofs built from such a flipped assignment (sampled bits),
- each field of a tampered proof leads to a rejection,
- serialisation round-trips, and truncated or padded encodings are refused.

## Caveats

- **Not audited.** There was no constant-time care, and the tests are not a soundness proof.
- **Security proof.** The parameters follow FAEST-128: 128-bit `Delta`, 128-bit AES
  seeds, BLAKE3 commitments. Against a quantum attacker this targets NIST category 1,
  like FAEST-128. The departures from FAEST have no formal proof here:
  - the VOLE check uses a 256-bit masked polynomial hash instead of FAEST's VOLEHash,
  - the constraint check goes up to degree 6, which costs `log2(6)` bits in the
    Schwartz-Zippel term, still near 2^-125.
- **No FAEST v2 tricks.** FAEST v2 shares one tree and grinds to shorten the openings.
  Neither is implemented. They would save another 1 to 3 KB.
- **Different security levels.** This prover targets 128 classical bits, the STARK 100
  conjectured bits. At 100 bits this proof would be smaller still.
- **Linear-size proof.** The proof grows linearly with the circuit. That is why it wins
  on one SHA-256 block, and why it would lose on the full relation (secp256k1 plus
  RIPEMD-160), where the STARK's logarithmic size is the better trade.
- **Linear-time verifier.** The verifier re-runs the circuit, which takes a few ms here.
- **Length is public.** The minikey length (22 or 30) is part of the statement, as in the STARK.
