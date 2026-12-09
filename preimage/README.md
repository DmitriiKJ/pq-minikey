# Preimage relation: the private key is public

A cheaper variant of the [minikey relation](../README.md). The spender reveals the private
key and proves only that it is the SHA-256 of a minikey they know. Everything after the
private key (public key, HASH160, address) the verifier recomputes itself.

| Prover | Prove | Verify | Peak memory | Proof size | Notes |
|---|---|---|---|---|---|
| [Hand-written STARK](stark/) | 11 ms | 2 ms | < 0.1 GB | 71 KB | zero-knowledge, 128 x 218 trace |
| same, blowup 64 | 29 ms | 2 ms | < 0.1 GB | 47 KB | zero-knowledge, 20 bits of grinding |
| [VOLE-in-the-head](voleith/) | 6.9 ms | 4.5 ms | < 0.1 GB | 27 KB | zero-knowledge, 128-bit target, 16 trees, 11.5 K committed bits; M4 Pro, see its README |
| [Ligero, plain Rust](ligero/) | 0.3 s | 0.2 s | 0.10 GB | 1.2 MB | WebGPU, zero-knowledge, 53 K constraints |
| [Ligero, native gadget](ligero-gadgets/) | 0.3 s | 0.2 s | 0.10 GB | 1.3 MB | WebGPU, zero-knowledge, 60 K constraints |
| [RISC Zero, precompile](risc0-precompiles/) | 2.4 s | 9 ms | 0.6 GB | 222 KB | 20 K cycles |
| [RISC Zero](risc0/) | 2.4 s | 9 ms | 0.6 GB | 222 KB | 24 K cycles |
| [Stwo-Cairo](stwo-cairo/) | 4.9 s | 20 ms | 11.2 GB | 13.5 MB (JSON) | not zero-knowledge, 44 K steps |
| [SP1](sp1/) | 8.3 s | 57 ms | 10.8 GB | 2.8 MB | 21 K cycles |
| [SP1, precompile](sp1-precompiles/) | 9.0 s | 58 ms | 10.8 GB | 2.8 MB | 11 K cycles |

Apple M5 Max, 18 threads, one run each except the hand-written STARK (median of 11). The
parameters, the units in the notes and the caveats are those of the
[top-level README](../README.md#reading-the-table).

## Scheme

1. The spender builds the spending transaction and takes its digest `msg`.
2. The spender publishes the private key `sk` of the output being spent and proves that
   `sk = SHA256(minikey)` for a minikey they know. `sk` and `msg` are public inputs.
3. The verifier checks the proof against `(sk, msg)` and checks by ordinary computation
   that `sk` is a valid private key whose public key hashes to the `h160` of the output.

The idea is the one of the full relation: an attacker with a quantum computer can
recover `sk` from an exposed public key, but not a SHA-256 preimage of `sk`. Knowing the
minikey is what tells the owner from the attacker, so `sk` itself does not have to stay
secret, provided the conditions below hold.

## Relation

| | |
|---|---|
| Public | `sk` (32 bytes), `msg` (32 bytes) |
| Witness | `minikey` (30 or 22 bytes) |

```text
sk = SHA256(minikey)    one block
```

`msg` takes no part in the computation. Each prover binds it the same way as in the full
relation.

## When this is safe

Publishing `sk` gives up what the full relation keeps hidden, so the variant relies on
rules outside the proof:

- **Spending by signature must be disabled** for these outputs, on this chain, for good.
  Otherwise whoever sees `sk` in the mempool signs their own transaction.
- **No other chain or fork** may accept a signature under the same key.
- **The proof must be bound to the transaction** (`msg`), or it can be attached to
  another one. The minikey must stay hidden for the same reason, so the proof still has to
  be zero-knowledge.

The full relation needs none of these assumptions.

## Reading the table

- **One SHA-256 block is all there is to prove**, which is why the hand-written STARK is
  ten times faster than for the full relation (11 ms against 120 ms).
- **The proof shrinks much less than the work**, 71 KB against 131 KB, because its size
  does not follow the number of rows. Each of the 29 queries opens one whole row of the
  trace, so more than half of the proof is proportional to the width of the table (218 columns
  against 432), and most of the rest is Merkle paths and FRI layers, which grow only with
  the logarithm of the height. A SHA-256 round needs the bits of five 32-bit words on one
  row, which sets the width whatever the number of rounds.
- **What does shrink the proof is fewer queries.** The trace is so small that a blowup of
  64 costs 29 ms, and with it 14 queries are enough: 47 KB. The first row of the table
  keeps blowup 8 to stay comparable with the full relation.
- **The zkVMs sit at their fixed cost.** Both RISC Zero guests are padded to a 2^16-cycle
  segment and SP1 takes 8 to 9 s for a guest that does nothing, so 11 K to 24 K cycles
  cost about the same as an empty program. For the same reason the SHA-256 precompile changes the cycle count
  and nothing else.
- **The Ligero gadget does not help.** For a single block the SDK's SHA-256 circuit gives
  more constraints (60 K) than the `sha2` crate compiled to WebAssembly (53 K).
- **The hand-written STARK cannot reach 100 bits of proven soundness in zero-knowledge
  mode**: the hiding commitment masks a bounded number of openings, and a 128-row trace
  cannot hide the 63 queries that takes. The row in
  the table is 100 bits conjectured, as in the top-level table.

## Running

```sh
../bench.sh preimage                               # all of them
../bench.sh preimage/stark preimage/risc0          # selected ones
```

Prerequisites are those of the full relation, see
[Getting started](../README.md#getting-started). The Stwo-Cairo program here does not use
garaga and needs no Python package.
