#!/usr/bin/env python3
"""Dump ELF section names/flags/sizes for the AION2 libs; look for NCPacker markers."""
import struct, sys, os

LIBS = "/Users/leeksov/Desktop/researches/android-aion2-research/apk/libs"

def parse_sections(path):
    with open(path, "rb") as f:
        data = f.read()
    assert data[:4] == b"\x7fELF", "not ELF"
    is64 = data[4] == 2
    assert is64, "expect 64-bit"
    shoff = struct.unpack_from("<Q", data, 0x28)[0]
    shents = struct.unpack_from("<H", data, 0x3A)[0]
    shnum = struct.unpack_from("<H", data, 0x3C)[0]
    shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
    shstr_off = struct.unpack_from("<Q", data, shoff + shstrndx * shents + 0x18)[0]
    secs = []
    for i in range(shnum):
        off = shoff + i * shents
        name_off, flags = struct.unpack_from("<IQ", data, off)
        addr, offset, size = struct.unpack_from("<QQQ", data, off + 0x10)
        name = data[shstr_off + name_off:data.index(b"\x00", shstr_off + name_off)].decode(errors="replace")
        secs.append((name, flags, addr, offset, size))
    return data, secs

SHT = {1: "PROGBITS", 8: "NOBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 7: "NOTE", 0x6FFFFFF6: "GNU_HASH", 0x6FFFFEF5: "GNU_HASH", 0x6FFFFFFD: "VERDEF", 0x6FFFFFFE: "VERNEED", 0x6FFFFFFF: "VERSYM", 0x6FFFFEF6: "GNU_VERSYM", 0x6474E550: "GNU_EH", 0x6474E551: "GNU_STACK", 0x6474E552: "GNU_RELRO", 0x6fffff05: "GNU_HASH"}
ALLOC = 0x2
WRITE = 0x1
EXEC = 0x4

def entropy(b):
    if not b:
        return 0.0
    from collections import Counter
    import math
    c = Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())

for fname in sorted(os.listdir(LIBS)):
    path = os.path.join(LIBS, fname)
    if not fname.endswith(".so"):
        continue
    data, secs = parse_sections(path)
    print(f"\n=== {fname} ({len(data)} bytes) ===")
    for name, flags, addr, offset, size in secs:
        t = SHT.get(flags & 0xF00000, "")
        awx = ("A" if flags & ALLOC else "") + ("W" if flags & WRITE else "") + ("X" if flags & EXEC else "")
        ent = ""
        if flags & ALLOC and size > 0 and size < 64 * 1024 * 1024 and name not in (".bss",):
            if offset + size <= len(data):
                e = entropy(data[offset:offset + min(size, 4 * 1024 * 1024)])
                ent = f" H={e:.2f}"
        print(f"  {name:20s} {awx or '---':3s} addr={addr:#012x} off={offset:#010x} size={size:#010x}{ent}")
    # search for NCPacker markers: repeated 4-byte pattern 5x (PackerInfoMeta name XOR'd to constant),
    # and section names like .ncg0
    for marker in (b".ncg0", b"ncg0", b"NCPacker", b"ncpacker", b"BB64", b"bb64", b"BBT", b"bbt"):
        idx = data.find(marker)
        if idx >= 0:
            print(f"  >>> marker {marker} at file off {idx:#x}")
    # repeated 4-byte block (5x) heuristic
    import re
    pat = re.compile(rb"(.{4})\1{4}", re.DOTALL)
    hits = []
    for m in pat.finditer(data):
        if len(set(m.group(1))) > 1:
            hits.append((m.start(), m.group(1).hex()))
        if len(hits) > 5:
            break
    if hits:
        print(f"  >>> repeated-4B candidates: {hits[:5]}")
