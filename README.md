# Post-quantum provers for Casascius minikeys

Benchmarks of hash-based (post-quantum) proof systems for one statement: *"I know the
minikey behind this P2PKH output"*, bound to the transaction that spends it. It follows
[pq-p2pkh](https://github.com/BlockstreamResearch/pq-p2pkh) and the bitcoin-dev thread
[Post-quantum spend paths for physical bitcoins](https://groups.google.com/g/bitcoindev/c/EDM-16MGLRQ).

| Proving system | Proving time | Verification time | Memory usage | Proof size | Notes |
|---|---|---|---|---|---|
| [Hand-written STARK](stark/) | 0.12 s | 10 ms | < 0.4 GB | 131 KB | Plonky3 AIR, zero-knowledge, 1024 x 432 trace |
| [Ligero, native gadgets](ligero-gadgets/) | 1.7 s | 0.7 s | 0.16 GB | 4.3 MB | WebGPU, zero-knowledge, 636 K constraints |
| [Ligero, plain Rust](ligero/) | 27 s | 15 s | 0.44 GB | 36 MB | WebGPU, zero-knowledge, 55 M constraints |
| [Stwo-Cairo](stwo-cairo/) | 5.8 s | 20 ms | 11.6 GB | 19 MB JSON, about 2 MB packed | Not zero-knowledge, 190 K steps |
| [RISC Zero, precompiles](risc0-precompiles/) | 4.7 s | 9 ms | 1.3 GB | 244 KB | 52 K cycles |
| [RISC Zero](risc0/) | 151 s | 45 ms | 10.3 GB | 1.1 MB | 3.47 M cycles |
| [SP1, precompiles](sp1-precompiles/) | 12.4 s | 127 ms | 13.8 GB | 5.8 MB | 28 K cycles |
| [SP1](sp1/) | 11.1 s | 57 ms | 13.5 GB | 2.8 MB | 818 K cycles |

Apple M5 Max, 18 cores, 48 GB, Rust 1.100.1. Hand-written STARK times are medians of 11
runs; the others are from one to three runs. Ligero uses the GPU, everything else the CPU.

## Scheme

A Casascius coin carries a *minikey*, a 30-character string (22 on 2011 Series 1 coins).
The private key is `SHA256(minikey)`, and the funds sit in an ordinary P2PKH output.

A quantum attacker who learns the public key can compute the private key, but not the
minikey: that would need a SHA-256 preimage. The spend path replaces the signature with a
proof of knowledge of that preimage:

1. The spender builds the spending transaction and takes its digest `msg`.
2. The spender proves that some minikey hashes down to the `h160` of the output being
   spent, without revealing the minikey or the public key. `msg` is a public input.
3. The verifier checks the proof against `(h160, msg)`.

The proof must be zero-knowledge: whoever learns the minikey can prove a different
transaction, and a leaked public key reopens the ECDSA path if that path still exists. The
binding to `msg` stops replay, since otherwise anyone could lift the proof from the mempool
and attach it to another transaction.

## Relation

| | |
|---|---|
| Public | `h160` (20 bytes), `msg` (32 bytes) |
| Witness | `minikey` (30 or 22 bytes) |

```text
sk   = SHA256(minikey)                          one block
P    = sk * G                                   secp256k1, fixed base
h160 = RIPEMD160(SHA256(0x04 || P.x || P.y))    two SHA-256 blocks, one RIPEMD-160 block
```

`msg` takes no part in the computation. The reference implementation is
[relation/src/lib.rs](relation/src/lib.rs); it reproduces the test vector of the Bitcoin
wiki (`S6c56bnXQiBjk9mqSYE7ykVQ7NzrRy` -> `1CciesT23BNionJeXrbxmjc7ywfiyM4oLW`).

The relation does not prove the minikey format: the base58 alphabet, the leading `S` and
the typo check (`SHA256(minikey || '?')[0] == 0`). They guard against typing errors and add
nothing to the knowledge claim.

## Reading the table

- **Security levels are not matched.** The hand-written STARK is at 100 bits of conjectured
  soundness by Plonky3's estimate (58 to 60 bits proven). Stwo runs at its default, stated
  as 96 bits conjectured. RISC Zero, SP1 and Ligero run at defaults that were not
  re-derived here.
- **These are classical security levels.** Against a quantum adversary the margin is
  smaller: Grover search roughly halves what Fiat-Shamir and grinding contribute, and
  collisions in the 248-bit Poseidon2 digests of the hand-written STARK cost fewer than
  the 124 bits they cost classically. No quantum security level was derived for any row.
- **Zero-knowledge.** Ligero is zero-knowledge by construction. Stwo is not. Whether the
  default RISC Zero and SP1 proof modes are zero-knowledge was not checked.
- **zkVM proofs** are the default STARK proofs (composite receipt for RISC Zero, core proof
  for SP1), with no recursion and no SNARK wrapping, so they stay hash-based.
- **The size in the notes is how much work the prover has to cover**, in each system's
  own unit, so the figures compare runs of one system and not different systems:
  - *cycles* (RISC Zero, SP1): RISC-V instructions executed by the proven program, the
    "guest". RISC Zero pads the count to a power of two for proving (2^17 with
    precompiles, 2^22 without).
  - *steps* (Stwo-Cairo): instructions executed by the Cairo virtual machine.
  - *constraints* (Ligero): quadratic constraints generated from the WebAssembly program.
  - *trace* (hand-written STARK): rows by columns of the table the proof commits to.
- **Precompiles** replace the guest's `sha2` and `k256` with the vendor's accelerated
  forks. RIPEMD-160 runs as ordinary guest code everywhere. The RISC Zero guest goes one
  step further and calls the point-addition precompile itself: `sk * G` is the sum of
  precomputed points `2^i * G` over the set bits of `sk`, about 128 additions and no
  doublings. With the patched `k256` alone the same guest takes 159 K cycles and 9.3 s.
- **SP1 precompiles do not help here.** A guest that only reads its input and commits it
  takes 8.6 s and gives a 2.8 MB proof on this machine. The whole relation adds about 2.5 s
  to that fixed cost, and each precompile table makes the proof larger.
- **The pq-p2pkh figures are for a heavier statement**: an ECDSA signature verification,
  which needs a variable-base scalar multiplication on top of the fixed-base one. Its SP1
  guest also has no precompiles and an older SP1. Without precompiles RISC Zero takes
  151 s here against 2 minutes there.
- **Valida** is not measured: its toolchain is released for Linux x86-64 only.

## Variant: the private key is public

[preimage/](preimage/) holds the same set of provers for a cheaper statement: the spender
reveals `sk` and proves only `sk = SHA256(minikey)`; the verifier derives the address from
`sk` itself. The hand-written STARK then takes 11 ms and 71 KB (47 KB at a higher blowup), RISC Zero 2.4 s.
A [VOLE-in-the-head prover](preimage/voleith/) takes 7 ms and 27 KB at a 128-bit target (on an M4 Pro). It is
safe only if spending by signature is disabled for these outputs; the conditions and the
full table are in [preimage/README.md](preimage/README.md).

## Limitations

- **Nothing here is audited.** The hand-written AIR has mutation tests, which catch missing
  constraints but are not a soundness proof. The Ligero and Cairo guests were only checked
  to reject a wrong address, a wrong transaction digest and a wrong minikey.
- **Ligero binds the transaction digest only through the prover's handling of public
  arguments.** The guests read `msg` and put no constraint on it. A proof does fail to
  verify against a different `msg` (the benchmark script checks this), but that rests on
  Ligero's argument handling, whose source carries a `TODO: assert public input`.
- **The proof reveals the minikey length.** In the hand-written STARK the length (22 or
  30) is a parameter of the AIR; the other guests take it from the argument size.
- **Verifier work is linear in the trace.** The 9 ms of the hand-written STARK include
  rebuilding the curve point table and evaluating the 859 periodic columns.
- **Verifier hash.** The hand-written STARK uses Poseidon2 Merkle trees. A verifier inside
  Bitcoin would more likely use SHA-256; that was not measured.
- **Zero-knowledge parameters** of the hand-written STARK are the library's example values
  and were not analysed.
- **Scalar range.** The hand-written STARK works modulo the group order and rejects only
  `sk = 0`; the reference also rejects `sk >= n`, which a hash hits with probability 2^-128.

## Getting started

The reference relation and the hand-written STARK need only a Rust toolchain:

```sh
cargo test --release      # tests of the relation and of the hand-written STARK
./bench.sh stark          # hand-written STARK benchmark
```

Every other prover needs its own tooling installed first:

| Benchmark | What to install | How |
|---|---|---|
| `risc0`, `risc0-precompiles` | RISC Zero toolchain | [official installer](https://dev.risczero.com/api/zkvm/install) (`rzup install`) |
| `sp1`, `sp1-precompiles` | SP1 toolchain | [official installer](https://docs.succinct.xyz/docs/sp1/getting-started/install) (`sp1up`) |
| `ligero`, `ligero-gadgets` | Ligero prover and verifier | `scripts/setup-ligero.sh`, about 15 minutes |
| `stwo-cairo` | Scarb 2.14.0, the Stwo prover (`cairo-prove`), the `garaga` Python package | Scarb from its [installer](https://docs.swmansion.com/scarb/download.html), the rest with `scripts/setup-stwo.sh`, about 3 minutes |

Ligero and Stwo have no installer and are built from source. The two setup scripts
download their sources at pinned commits and build them into a `third_party/` folder at
the root of this repository. The folder is in `.gitignore`: it holds only those downloaded
and built tools, and the benchmark scripts look for the provers there. Nothing is installed
system-wide, and deleting the folder removes everything the scripts created.

Then run the benchmarks, all of them or by name:

```sh
./bench.sh                         # everything
./bench.sh risc0-precompiles sp1   # selected ones
```

Each run prints the proving time, verification time and proof size. The README in each
directory lists the exact prerequisites and the command for that prover alone.
