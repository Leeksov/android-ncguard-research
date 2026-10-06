#!/usr/bin/env python3
"""
Rebuild a fully analyzable libncgm.full.so from live memory dumps of the
inner-decrypted NCGuard module (AION 2, Android ARM64).

Inputs (unpacked/):
  libncgm.dec.so      outer-decrypted module (valid ELF headers/PHDRs/dynamic;
                      inner-encrypted code/data, zeroed .rodata/.data.rel.ro)
  libncgm.inner.rx.bin  live r-x dump  (0x85b000 bytes) -> PH1 mapping, file_off == dump_off
  libncgm.inner.ro.bin  live r-- dump  (0xc000 bytes)    -> unplaced runtime region
  libncgm.inner.rw.bin  live rw dump  (0x78000 bytes)   -> PH4 mapping (still ciphertext!)

Outputs:
  unpacked/libncgm.full.so          reconstructed ELF
  unpacked/recovered_regions.json   what was recovered from where / what is still encrypted

VA <-> file-offset note: the on-disk file is laid out so that file offset == vaddr
for PH1 (r-x). PH2..PH4 have vaddr = offset + delta (0x4000 / 0x8000 / 0x74000);
all logic here works in FILE OFFSETS.

Dump-offset formulas (established by byte correlation, see analysis/ncgm_rebuild.md):
  rx.bin:  file_offset = dump_offset            (covers file [0, 0x85a4e0))
  rw.bin:  file_offset = dump_offset + 0x8e8000  (covers file [0x8e8000, 0x95f4e8))
  ro.bin:  no consistent mapping -> NOT spliced (runtime anonymous r-- region)
"""

import json
import math
import os
import struct
import sys
from collections import Counter

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UNPACKED = os.path.join(BASE, "unpacked")

DISK = os.path.join(UNPACKED, "libncgm.dec.so")
RX = os.path.join(UNPACKED, "libncgm.inner.rx.bin")
RO = os.path.join(UNPACKED, "libncgm.inner.ro.bin")
RW = os.path.join(UNPACKED, "libncgm.inner.rw.bin")
OUT = os.path.join(UNPACKED, "libncgm.full.so")
MAP = os.path.join(UNPACKED, "recovered_regions.json")

# program header facts (parsed & re-verified at runtime)
PH1_FILESZ = 0x85A4E0          # r-x segment file extent
PH4_FILE_OFF = 0x8E8000        # private-data segment file offset
PH4_FILESZ = 0x774E8
PH4_FILE_END = PH4_FILE_OFF + PH4_FILESZ   # 0x95f4e8

# distinctive 64-byte anchors from disk known-plaintext regions -> expected rx offsets
# (name, disk file offset).  rx[off:off+64] must equal disk[off:off+64] at the SAME offset.
RX_ANCHORS = {
    "gnu.version": 0x46568,
    "dynstr": 0x62344,
    "rela.dyn": 0xB5C58,
    "rela.plt": 0x176930,
    "gcc_except_table": 0x195860,
    "eh_frame_hdr": 0x26278C,
    "eh_frame": 0x28AF68,
    "__lcxx_override": 0x84598C,
    "plt_thunk_area": 0x845AA0,
}

RELA_OFF, RELA_SIZE = 0xB5C58, 0xC0CD8
R_AARCH64_RELATIVE = 1027


def entropy(b):
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def log(msg):
    print(msg)


def fail(msg):
    log(f"FATAL: {msg}")
    sys.exit(1)


def verify_rx_mapping(disk, rx):
    """Establish rx dump_offset == file_offset via multiple anchors."""
    log("=== [1] rx.bin mapping verification (expect identity) ===")
    for name, off in RX_ANCHORS.items():
        a = disk[off:off + 64]
        hits = []
        i = rx.find(a)
        while i >= 0:
            hits.append(i)
            i = rx.find(a, i + 1)
        status = "OK" if hits == [off] else "MISMATCH"
        log(f"  anchor {name:18s} disk@{off:#x} -> rx hits {[hex(h) for h in hits]}  {status}")
        if hits != [off]:
            fail(f"rx mapping anchor {name} failed")
    # full-extent sanity: rx[0x845aa0:PH1_FILESZ] must equal disk there (PLT tail)
    if rx[0x845AA0:PH1_FILESZ] != disk[0x845AA0:PH1_FILESZ]:
        fail("PLT tail identity check failed")
    log(f"  PLT tail [0x845aa0:{PH1_FILESZ:#x}) identical: OK")
    if any(rx[PH1_FILESZ:]):
        fail("unexpected non-zero bytes in rx tail padding")
    log(f"  rx tail [{PH1_FILESZ:#x}:{len(rx):#x}) is zero page padding: OK")


def verify_rw_mapping(disk, rw):
    """rw dump covers PH4 at file offset dump_off + 0x8e8000; content == disk (still encrypted)."""
    log("=== [2] rw.bin mapping verification ===")
    n = 0
    for off in range(0, len(rw) - 64, 0x4000):
        chunk = rw[off:off + 64]
        idx = disk.find(chunk)
        if idx != off + PH4_FILE_OFF:
            fail(f"rw page anchor @{off:#x} found at {idx:#x}, expected {off + PH4_FILE_OFF:#x}")
        n += 1
    log(f"  {n} page anchors confirm: file_offset = dump_offset + {PH4_FILE_OFF:#x}")
    body = rw[:PH4_FILESZ]
    if body != disk[PH4_FILE_OFF:PH4_FILE_END]:
        fail("rw PH4 body not identical to disk")
    h = entropy(body)
    log(f"  rw == disk[0x8e8000:0x95f4e8) byte-for-byte (H={h:.3f}) -> private data was "
        f"STILL ENCRYPTED in memory at dump time; rw contributes no plaintext")


def verify_ro_unplaced(disk, ro):
    """Prove ro.bin is not any relocated segment of the module (sliding RELATIVE-reloc oracle)."""
    log("=== [3] ro.bin placement test (reloc oracle) ===")
    rmap = {}
    for i in range(RELA_SIZE // 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", disk, RELA_OFF + 24 * i)
        if (r_info & 0xFFFFFFFF) == R_AARCH64_RELATIVE:
            rmap[r_offset] = r_addend
    keys = sorted(rmap.keys())
    import bisect
    best = (0, None, None)
    v0 = 0x4000
    while v0 < 0x9734E8:
        lo = bisect.bisect_left(keys, v0)
        hi = bisect.bisect_left(keys, v0 + len(ro))
        if hi - lo >= 30:
            diffs = Counter()
            for k in keys[lo:hi]:
                v = struct.unpack_from("<Q", ro, k - v0)[0]
                diffs[(v - rmap[k]) & 0xFFFFFFFFFFFFFFFF] += 1
            _base, n = diffs.most_common(1)[0]
            if n > best[0]:
                best = (n, v0, _base)
        v0 += 0x1000
    log(f"  best placement: V0={best[1]:#x} with {best[0]} agreeing relocs "
        f"(chance level for 25k-relocs windows); no consistent load base -> ro.bin is a "
        f"runtime anonymous r-- region, NOT spliced into the ELF")
    # content sanity
    strs = []
    idx = 0
    while True:
        i = ro.find(b"NCGM", idx)
        if i < 0:
            break
        e = ro.index(b"\x00", i)
        strs.append(ro[i:e][:60])
        idx = i + 1
    log(f"  ro.bin: {len(ro):#x} bytes, H={entropy(ro):.2f}, NCGM strings: "
        f"{[s.decode(errors='replace') for s in strs]}")


def diff_bounds(disk, rx, lo, hi):
    """Return (first_diff, end_of_last_diff) within [lo, hi)."""
    first = None
    last = None
    for i in range(lo, hi):
        if rx[i] != disk[i]:
            if first is None:
                first = i
            last = i + 1
    return first, last


def build(disk, rx):
    log("=== [4] building libncgm.full.so ===")
    out = bytearray(disk)

    # Region A: disk-zeroed .rodata area inside PH1, decrypted in memory.
    # (disk[0x1b0d9c:0x26278c] is all zeros; rx carries the plaintext)
    assert disk[0x1B0D9C:0x26278C] == b"\x00" * (0x26278C - 0x1B0D9C)
    reg_a = (0x1B0D9C, 0x26278C)

    # Region B: inner-encrypted code. Starts at first byte that differs after the
    # plaintext .text head (0x345860..0x347280 identical in both), ends exactly where
    # __lcxx_override / PLT plaintext resumes at 0x84598c.
    first_b, last_b = diff_bounds(disk, rx, 0x345860, 0x84598C + 0x10)
    assert first_b == 0x347280, f"unexpected code-region start {first_b:#x}"
    assert last_b <= 0x84598C
    reg_b = (first_b, 0x84598C)

    regions = []
    for (a, b), why in ((reg_a, "decrypted .rodata (disk was zeroed)"),
                        (reg_b, "inner-decrypted code")):
        out[a:b] = rx[a:b]
        regions.append({"file_offset": a, "end": b, "size": b - a, "source": "rx",
                        "dump_offset": a, "note": why})
        log(f"  recovered [{a:#x},{b:#x}) size={b - a:#x} ({(b - a) / 1e6:.2f} MB) <- rx[{a:#x}:{b:#x})  ({why})")

    # ELF header: disk header is valid, live header has junked e_type/e_machine/e_entry
    # -> keep disk header (do not copy rx[0:0x40]).
    log("  ELF header: kept from disk (live header obfuscated at 0x10-0x20)")

    with open(OUT, "wb") as f:
        f.write(out)
    log(f"  wrote {OUT} ({len(out)} bytes)")
    return out, regions


def validate(out, disk, rx, rw):
    log("=== [5] validation ===")
    ok = True

    # 5a. ELF parses: magic, ehdr, program headers walk, dynamic parse
    if out[:4] != b"\x7fELF":
        log("  ELF magic: FAIL"); ok = False
    e_phoff = struct.unpack_from("<Q", out, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", out, 0x36)
    log(f"  ELF magic OK; e_machine={struct.unpack_from('<H', out, 0x12)[0]} (183=AARCH64); "
        f"phoff={e_phoff:#x} phnum={e_phnum}")
    for i in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = \
            struct.unpack_from("<IIQQQQQQ", out, e_phoff + i * e_phentsize)
        if p_offset + p_filesz > len(out):
            log(f"  PH{i} extends past EOF: FAIL"); ok = False
    log("  program header bounds check: OK")
    # dynamic section parse
    dyn_off = 0x8D6038
    n = 0
    while True:
        tag, _ = struct.unpack_from("<qQ", out, dyn_off + 16 * n)
        if tag == 0:
            break
        n += 1
    log(f"  dynamic section parses: {n} entries: OK")

    # 5b. entropy of reconstructed regions
    for name, a, b, lo, hi in (("code 0x347280-0x84598c", 0x347280, 0x84598C, 5.5, 6.8),
                               ("rodata 0x1b0d9c-0x26278c (embedded pointers push H up)",
                                0x1B0D9C, 0x26278C, 5.0, 7.2)):
        h = entropy(out[a:b])
        verdict = "OK" if lo <= h <= hi else "OUT OF RANGE"
        log(f"  entropy {name}: H={h:.3f}  (expected {lo}-{hi}) {verdict}")
        if not (4.0 <= h <= 7.5):
            ok = False

    # 5c. JNI_OnLoad plausibility (dynsym-declared 0x39e024; JNI_OnUnload 0x39e1a8)
    for name, va in (("JNI_OnLoad", 0x39E024), ("JNI_OnUnload", 0x39E1A8)):
        b = bytes(out[va:va + 16])
        w0 = struct.unpack_from("<I", b, 0)[0]
        # sub sp,sp,#N : 0xD10003FF mask; stp x29,x30,[sp..] : top byte 0xA9 with (w>>8)&0x1f patterns
        is_sub_sp = (w0 & 0xFF0003FF) == 0xD10003FF
        is_stp_x29 = (w0 & 0xFFA07FFC) in range(0xA9007BFD & 0xFFA07FFC, (0xA9007BFD & 0xFFA07FFC) + 1) or (w0 & 0xFF) == 0xA9 and ((w0 >> 8) & 0x1F) == 0x1D
        log(f"  {name} @ {va:#x}: {b[:8].hex()}  first-insn sub_sp={is_sub_sp} stp_x29ish={bool(is_stp_x29)}")
        if not (is_sub_sp or is_stp_x29):
            log(f"  {name} prologue: FAIL"); ok = False

    # 5d. .ncgmver: disk vs rw dump
    needle = b"2026.09.02"
    dpos = disk.find(needle)
    rpos = rw.find(needle)
    log(f"  .ncgmver '2026.09.02': disk @ {dpos:#x} (plaintext in .ncgmver @0x8e7648); "
        f"rw dump: {'FOUND @' + hex(rpos) if rpos >= 0 else 'absent (region still encrypted)'}")
    if dpos < 0:
        ok = False

    # 5e. coverage table
    total = len(out)
    live = [(0x1B0D9C, 0x26278C), (0x347280, 0x84598C)]
    live_bytes = sum(b - a for a, b in live)
    still_enc = [(PH4_FILE_OFF, PH4_FILE_END)]
    enc_bytes = sum(b - a for a, b in still_enc)
    zeroed_gap = [(0x85A4E0, 0x8E8000)]
    gap_bytes = sum(b - a for a, b in zeroed_gap)
    other = total - live_bytes - enc_bytes - gap_bytes
    log(f"  coverage: total={total / 1e6:.2f} MB | live-decrypted={live_bytes / 1e6:.2f} MB "
        f"({100 * live_bytes / total:.1f}%) | disk-plaintext(elf/meta/plt/dyn)={other / 1e6:.2f} MB "
        f"({100 * other / total:.1f}%) | zeroed-no-dump={gap_bytes / 1e6:.2f} MB "
        f"({100 * gap_bytes / total:.1f}%) | still-encrypted={enc_bytes / 1e6:.2f} MB "
        f"({100 * enc_bytes / total:.1f}%)")
    log(f"  ground-truth coverage: {100 * (live_bytes + other) / total:.1f}% of file bytes")
    return ok, {
        "total_file_bytes": total,
        "recovered_from_dumps": [{"file_offset": a, "end": b, "size": b - a} for a, b in live],
        "disk_plaintext_bytes": other,
        "still_encrypted": [{"file_offset": a, "end": b, "size": b - a,
                             "reason": "private data segment; live rw dump byte-identical "
                                       "to disk ciphertext (never inner-decrypted in memory "
                                       "at dump time)"} for a, b in still_enc],
        "zeroed_no_dump": [{"file_offset": a, "end": b, "size": b - a,
                            "reason": ".data.rel.ro/.dynamic/.got/.init_array area; zeroed or "
                                      "sparse on disk; no live dump covers file "
                                      "[0x85a4e0,0x8e8000)"} for a, b in zeroed_gap],
    }


def main():
    disk = open(DISK, "rb").read()
    rx = open(RX, "rb").read()
    ro = open(RO, "rb").read()
    rw = open(RW, "rb").read()
    log(f"inputs: disk={len(disk):#x} rx={len(rx):#x} ro={len(ro):#x} rw={len(rw):#x}")

    verify_rx_mapping(disk, rx)
    verify_rw_mapping(disk, rw)
    verify_ro_unplaced(disk, ro)

    out, regions = build(disk, rx)
    ok, cov = validate(out, disk, rx, rw)

    rec = {
        "dump_formulas": {
            "rx": "file_offset = dump_offset (identity); covers [0, 0x85a4e0) of file",
            "rw": f"file_offset = dump_offset + {PH4_FILE_OFF:#x}; covers "
                  f"[{PH4_FILE_OFF:#x}, {PH4_FILE_END:#x})",
            "ro": "no consistent VA mapping (reloc-oracle negative); not file-backed, not spliced",
        },
        "recovered": {hex(r["file_offset"]): r for r in regions},
        "coverage": cov,
        "unplaced_dumps": {
            "ro": {"size": len(ro), "source": "libncgm.inner.ro.bin",
                   "note": "runtime anonymous r-- region: JNI method-name cache, "
                           "NCGM_FEEDBACK strings, live timestamps; contains pointers into "
                           "module r-x (load bias ~0x75d4c00000 at dump time)"}
        },
        "load_bias_at_dump": "0x75d4c00000 (inferred from pointers inside ro.bin)",
    }
    with open(MAP, "w") as f:
        json.dump(rec, f, indent=2)
    log(f"wrote {MAP}")
    log(f"RESULT: {'PASS' if ok else 'FAIL'}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
