#!/usr/bin/env python3
"""Writes the argument file for the Cairo minikey program.

Usage: gen_args.py <minikey> <msg hex, 32 bytes> <out.json>

Needs the `garaga` Python package for the scalar-multiplication hint. Arguments follow the
Serde layout of `main(minikey: Array<u8>, msg: u256, hint: Span<felt252>)`.
"""
import hashlib
import json
import sys

from garaga import garaga_rs

GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP256K1 = 2


def main():
    minikey = sys.argv[1].encode()
    msg = int(sys.argv[2], 16)
    sk = int.from_bytes(hashlib.sha256(minikey).digest(), "big")
    # (include_points_and_scalars=False, serialize_as_pure_felt252_array=False): the bare hint.
    hint = garaga_rs.msm_calldata_builder([GX, GY], [sk], SECP256K1, False, False)

    felts = [len(minikey), *minikey, msg & (2**128 - 1), msg >> 128, len(hint), *hint]
    with open(sys.argv[3], "w") as f:
        json.dump([hex(x) for x in felts], f)


if __name__ == "__main__":
    main()
