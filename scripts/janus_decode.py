#!/usr/bin/env python3
"""Janus string decoder for NCSoft Android (NCPacker / NCGuard) binaries.

Algorithm (recovered from libUnreal.so stub):
    JanusString = { u8 seed = 109; u8 pad[7]; pair<int, vector<u8>> data }
    key         = (109 + len) & 0xFF
    x[i]        = enc[i] XOR key          # single-byte XOR, constant per string
    out[i]      = ROT13(x[i])             # Caesar-13 on letters only, a-z / A-Z
                                            wrap independently; digits/symbols pass through

Usage:
    python3 janus_decode.py 5 3 11 20 30 8
    python3 janus_decode.py hex cbc4ebe2f3ecf7cbf5e2f3ecf3e2e9dae7e4d5e0f7ebe2f7
    python3 janus_decode.py scan /path/to/lib.so   # heuristically not supported; use IDA
"""
import sys


def janus(data: bytes) -> str:
    k = (109 + len(data)) & 0xFF
    out = []
    for b in data:
        b ^= k
        if 0x61 <= b <= 0x7A:
            b = (b - 0x61 + 13) % 26 + 0x61
        elif 0x41 <= b <= 0x5A:
            b = (b - 0x41 + 13) % 26 + 0x41
        out.append(chr(b))
    return "".join(out)


def main() -> None:
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    mode = sys.argv[1]
    if mode == "dec":
        data = bytes(int(x) for x in sys.argv[2:])
    elif mode == "hex":
        data = bytes.fromhex(sys.argv[2])
    else:
        print(__doc__)
        sys.exit(1)
    print(f"len={len(data)} key={(109 + len(data)) & 0xFF:#04x}")
    print(repr(janus(data)))


if __name__ == "__main__":
    main()
