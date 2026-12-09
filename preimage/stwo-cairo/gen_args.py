#!/usr/bin/env python3
"""Writes the argument file for the Cairo preimage program.

Usage: gen_args.py <minikey> <msg hex, 32 bytes> <out.json>

Arguments follow the Serde layout of `main(minikey: Array<u8>, msg: u256)`.
"""
import json
import sys


def main():
    minikey = sys.argv[1].encode()
    msg = int(sys.argv[2], 16)
    felts = [len(minikey), *minikey, msg & (2**128 - 1), msg >> 128]
    with open(sys.argv[3], "w") as f:
        json.dump([hex(x) for x in felts], f)


if __name__ == "__main__":
    main()
