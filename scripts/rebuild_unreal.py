#!/usr/bin/env python3
"""
Rebuild a fully-decrypted libUnreal.full.so from 4 live memory dumps of the
AION 2 UE4 module (Android ARM64), same playbook as rebuild_ncgm.py.

Inputs (unpacked/):
  libUnreal.dec.so   outer-decrypted module on disk. Valid ELF/PHDR/dynamic/
                     dynsym/sections, BUT:
                       - PH2 (r-x .text, off 0x19a7000, 167MB) is fully
                         inner-encrypted on disk (H=8.0, only 0.4% of bytes
                         match the live mapping)
                       - PH1 spans large disk-ZEROED .rodata areas (H=0)
                       - PH3 (.data.rel.ro) + PH4 (.got/.data) hold scrambled
                         pointers on disk that are only resolved in memory
                       - live ELF header fields e_type/e_entry/e_shoff are
                         junked by the protector (keep disk header)
  libunreal_live/seg_000_*  four live dumps of the module mappings (parent
                     process), covering PH1..PH4 file ranges page-exactly.

File-offset mapping (verified below, VA==file offset - per-segment delta):
  seg_000_753120c000-7532bb3000  0x19a7000 B -> file [0,          0x19a7000)  PH1 (r--)
  seg_000_7532bb7000-753d2aa000  0xa6f3000 B -> file [0x19a7000, 0xc09a000)  PH2 (r-x)
  seg_000_753d2ad000-753e66c000  0x13bf000 B -> file [0xc099000, 0xd458000)  PH3 (r--)
  seg_000_753e66f000-753e683000  0x14000   B -> file [0xd457000, 0xd46b000)  PH4 (rw)

  dumps 2/3 overlap by one page @0xc099000 and dumps 3/4 @0xd457000; the
  r-x dump's tail page is kernel zero-fill past PH2 filesz (0xc099210), the
  authoritative content there comes from dump3. Load bias at dump time:
  0x753120c000 (from pointers inside the dumps).

Outputs:
  unpacked/libUnreal.full.so       reconstructed ELF (disk + live splices)
  unpacked/unreal_recovered_regions.json   coverage / source map
"""

import json
import math
import os
import struct
import sys
from collections import Counter

import numpy as np

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UNPACKED = os.path.join(BASE, "unpacked")
LIVE = os.path.join(UNPACKED, "libunreal_live")

DISK = os.path.join(UNPACKED, "libUnreal.dec.so")
OUT = os.path.join(UNPACKED, "libUnreal.full.so")
MAP = os.path.join(UNPACKED, "unreal_recovered_regions.json")

DUMPS = {  # name -> (file, claimed file offset of dump[0])
    "ph1": (os.path.join(LIVE, "seg_000_753120c000-7532bb3000"), 0x0),
    "ph2": (os.path.join(LIVE, "seg_000_7532bb7000-753d2aa000"), 0x19A7000),
    "ph3": (os.path.join(LIVE, "seg_000_753d2ad000-753e66c000"), 0xC099000),
    "ph4": (os.path.join(LIVE, "seg_000_753e66f000-753e683000"), 0xD457000),
}

LOAD_BIAS = 0x753120C000

# distinctive 64-byte anchors from disk known-plaintext (PH1 metadata region);
# dump1[d:d+64] must equal disk[d:d+64] at the SAME offset (identity mapping).
# (all offsets must be < PH1 filesz 0x19a698c; page0 uses a 16-byte window
# because the live header junkes e_type/e_entry/e_shoff at 0x10-0x3f)
D1_ANCHORS = {
    "elf_magic":       (0x0, 0x10),
    "gnu.version":     (0x4728, 64),
    "gnu.version_r":   (0x4CD4, 64),
    "gnu.hash":        (0x4D78, 64),
    "dynstr":          (0x5110, 64),
    "rela.dyn":        (0x9338, 64),
    "relr.dyn":        (0x9480, 64),
    "rela.plt":        (0x59AB8, 64),
    "gcc_except_tbl":  (0xB26F5C, 64),
    "eh_frame_hdr":    (0xB88CFC, 64),
    "eh_frame":        (0xE2F158, 64),
}

UE4_MARKERS = (b"UE4", b"/Engine/", b"UnrealEngine", b"Unreal", b"LLM",
               b"FApp", b"AION")


def log(msg):
    print(msg)


def fail(msg):
    log(f"FATAL: {msg}")
    sys.exit(1)


def entropy(buf):
    b = np.ascontiguousarray(buf).tobytes() if isinstance(buf, np.ndarray) else bytes(buf)
    if not b:
        return 0.0
    c = np.bincount(np.frombuffer(b, dtype=np.uint8), minlength=256)
    p = c[c > 0] / c.sum()
    return float(-(p * np.log2(p)).sum())


class ELF:
    """Minimal ELF64 little-endian parser over a numpy memmap."""

    def __init__(self, buf):
        self.b = buf
        h = buf[:64].tobytes()
        assert h[:4] == b"\x7fELF" and h[4] == 2 and h[5] == 1, "not ELF64 LE"
        self.e_type, self.e_machine = struct.unpack_from("<HH", h, 0x10)
        self.e_entry = struct.unpack_from("<Q", h, 0x18)[0]
        self.e_phoff = struct.unpack_from("<Q", h, 0x20)[0]
        self.e_shoff = struct.unpack_from("<Q", h, 0x28)[0]
        self.e_phentsize, self.e_phnum = struct.unpack_from("<HH", h, 0x36)
        self.e_shentsize, self.e_shnum, self.e_shstrndx = struct.unpack_from("<HHH", h, 0x3A)
        self.ph = [struct.unpack_from("<IIQQQQQQ", buf, self.e_phoff + i * self.e_phentsize)
                   for i in range(self.e_phnum)]
        self.loads = [p for p in self.ph if p[0] == 1]
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", buf, self.e_shoff + i * self.e_shentsize)
                   for i in range(self.e_shnum)]
        shstr = self.sh[self.e_shstrndx]
        s0 = shstr[4]
        raw = buf[s0:s0 + shstr[5]].tobytes()
        self.sec_names = [raw[s[0]:].split(b"\x00")[0].decode(errors="replace")
                          if s[0] < len(raw) else "" for s in self.sh]

    def va2file(self, va):
        for p in self.loads:
            if p[3] <= va < p[3] + p[5]:
                return p[2] + (va - p[3])
        return None

    def dynsym_lookup(self, want):
        dyn = next(p for p in self.ph if p[0] == 2)
        strtab = symtab = syment = 0
        n = 0
        while True:
            tag, val = struct.unpack_from("<qQ", self.b, dyn[2] + 16 * n)
            if tag == 0:
                break
            if tag == 5:
                strtab = val
            elif tag == 6:
                symtab = val
            elif tag == 11:
                syment = val
            n += 1
        so, yo = self.va2file(strtab), self.va2file(symtab)
        out = {}
        for i in range(0, 0x400000, syment):
            st_name, st_info, st_other, st_shndx, st_value, st_size = \
                struct.unpack_from("<IBBHQQ", self.b, yo + i)
            if st_name == 0 and st_value == 0:
                if i > 0 and struct.unpack_from("<I", self.b, yo + i + syment)[0] == 0:
                    break
                continue
            end = self.b[so + st_name:so + st_name + 128].tobytes()
            nm = end.split(b"\x00")[0].decode(errors="replace")
            if nm == want:
                out[nm] = (st_value, st_size)
            if not end.strip(b"\x00"):
                break
        return out


def verify_ph_coverage(elf, disk, dumps):
    """Task 1: each dump must cover exactly one PT_LOAD's file range (page-rounded)."""
    log("=== [1] PT_LOAD vs live-dump coverage ===")
    ok = True
    expect = []
    for i, p in enumerate(elf.loads):
        off, filesz = p[2], p[5]
        map_off = off & ~0xFFF            # mappings start page-rounded down
        map_end = (off + filesz + 0xFFF) & ~0xFFF
        expect.append((map_off, map_end, off, filesz, p))
        log(f"  PH_LOAD[{i}] off={off:#010x} filesz={filesz:#010x} -> mapping "
            f"[{map_off:#x},{map_end:#x}) flags={p[1]} vaddr={p[3]:#x}")
    order = ["ph1", "ph2", "ph3", "ph4"]
    for j, key in enumerate(order):
        path, foff = DUMPS[key]
        d = np.memmap(path, dtype=np.uint8, mode="r")
        exp_off, exp_end, off, filesz, p = expect[j]
        cover_end = foff + len(d)
        status = "OK" if (foff == exp_off and cover_end == exp_end) else "MISMATCH"
        log(f"  {key}: dump {os.path.basename(path)} {len(d):#x} B -> file "
            f"[{foff:#x},{cover_end:#x}) vs mapping [{exp_off:#x},{exp_end:#x}): {status}")
        if status != "OK":
            ok = False
    # overlap consistency
    d2 = dumps["ph2"]
    d3 = dumps["ph3"]
    ov = 0xC09A000 - 0xC099000
    agree = bool((d2[0xC099000 - 0x19A7000:0xC099000 - 0x19A7000 + 0x210]
                  == d3[:0x210]).all())
    log(f"  dump2/dump3 agree on PH2 tail [0xc099000,+0x210): {agree}")
    if not agree:
        ok = False
    # dump2's view of the PH3 page is the pristine disk image (protector maps
    # full file pages); the authoritative resolved content comes from dump3,
    # which is what gets spliced into [0xc099000, 0xc09a000).
    pristine = bool((d2[0xC099000 - 0x19A7000 + 0x210:0xC099000 - 0x19A7000 + ov]
                     == disk[0xC099210:0xC09A000]).all())
    log(f"  dump2 overlap-page tail == pristine disk (PH3 unresolved view): {pristine} "
        f"(dump3's resolved view wins)")
    if not pristine:
        ok = False
    return ok


def verify_d1(disk, d1):
    """dump1 identity mapping via anchors; report zeroed-on-disk recovery ranges."""
    log("=== [2] dump1 (PH1 r--) identity verification ===")
    for name, (off, n) in D1_ANCHORS.items():
        if off + n > len(d1):
            fail(f"dump1 anchor {name}@{off:#x} outside dump")
        a = disk[off:off + n]
        if a.tobytes() != d1[off:off + n].tobytes():
            fail(f"dump1 anchor {name}@{off:#x} mismatch")
        log(f"  anchor {name:16s} @{off:#010x} ({n} B): OK")
    # classify pages: identical / disk-zero(recovered) / other
    pages = {}
    cur = None
    ranges = {"zero": [], "diff_nonzero": []}
    for p in range(0, len(d1), 0x1000):
        dp = disk[p:p + 0x1000]
        lp = d1[p:p + 0x1000]
        if dp.tobytes() == lp.tobytes():
            cat = "identical"
        elif not dp.any():
            cat = "zero"
        else:
            cat = "diff_nonzero"
        pages[p] = cat
        if cat in ranges:
            if ranges[cat] and ranges[cat][-1][1] == p:
                ranges[cat][-1][1] = p + 0x1000
            else:
                ranges[cat].append([p, p + 0x1000])
    c = Counter(pages.values())
    log(f"  pages: total={len(pages)} {dict(c)}")
    for cat, rs in ranges.items():
        for a, b in rs:
            log(f"  {cat:12s} [{a:#x},{b:#x}) size={b - a:#x}")
    nz = [hex(p) for p, ct in pages.items() if ct == "diff_nonzero"]
    log(f"  diff_nonzero pages: {nz}")
    # page 0: confirm diffs confined to junked header fields
    hdr_diff = np.nonzero(disk[:0x40] != d1[:0x40])[0]
    log(f"  page0 header diff bytes: {[hex(x) for x in hdr_diff]} "
        f"(e_type/e_entry/e_shoff junked in live -> keep disk header)")
    if "0x0" not in nz:
        fail("page0 not flagged: anchor logic broken")
    # other diff_nonzero pages: live must only fill DISK-ZERO bytes (no overwrite
    # of real disk content) — these are partially-zeroed .rodata pages
    for p, ct in pages.items():
        if ct != "diff_nonzero" or p == 0:
            continue
        dp, lp = disk[p:p + 0x1000], d1[p:p + 0x1000]
        diff_at_nonzero_disk = bool(((dp != lp) & (dp != 0)).any())
        if diff_at_nonzero_disk:
            fail(f"page {p:#x}: live overwrites non-zero disk content")
        log(f"  page {p:#x}: live fills disk-zero area only (partial .rodata page): OK")
    return ranges["zero"]


def verify_d2(elf, disk, d2):
    """dump2 = PH2 r-x. Disk is ciphertext (H~8); live is plaintext code.
    Proof: dynsym export ANativeActivity_onCreate must decode as an ARM64
    prologue in live and be ~random on disk."""
    log("=== [3] dump2 (PH2 r-x) decryption proof ===")
    sym = elf.dynsym_lookup("ANativeActivity_onCreate")
    if "ANativeActivity_onCreate" not in sym:
        fail("ANativeActivity_onCreate not in dynsym")
    va, sz = sym["ANativeActivity_onCreate"]
    foff = elf.va2file(va)
    i = foff - 0x19A7000
    live = d2[i:i + 16].tobytes()
    dsk = disk[foff:foff + 16].tobytes()
    w0 = struct.unpack_from("<I", live)[0]
    sub_sp = (w0 & 0xFF0003FF) == 0xD10003FF
    stp_x29 = (w0 & 0xFF) == 0xA9 and ((w0 >> 8) & 0x1F) == 0x1D
    log(f"  ANativeActivity_onCreate: va={va:#x} file={foff:#x} size={sz:#x}")
    log(f"  live: {live.hex()}")
    log(f"    w0={w0:#010x} sub_sp={sub_sp} stp_x29ish={stp_x29}")
    log(f"  disk: {dsk.hex()}  H(disk 4K)={entropy(disk[foff:foff + 0x1000]):.3f} "
        f"H(live 4K)={entropy(d2[i:i + 0x1000]):.3f}")
    if not (sub_sp or stp_x29):
        fail("ANativeActivity_onCreate live bytes are not an ARM64 prologue")
    if entropy(disk[foff:foff + 0x1000]) < 7.0:
        fail("disk ANativeActivity page not ciphertext?")
    same = float((d2 == disk[0x19A7000:0x19A7000 + len(d2)]).mean())
    log(f"  dump2 vs disk identical byte fraction: {same * 100:.3f}% (expect ~0.4%)")
    if same > 0.05:
        fail("dump2 unexpectedly similar to disk ciphertext")
    return foff


def verify_d3_d4(elf, disk, d3, d4):
    """dump3 = PH3 (.data.rel.ro etc.); dump4 = PH4 (.got/.data). Disk holds
    scrambled pointers; live holds load-bias-relative resolved pointers."""
    log("=== [4] dump3/dump4 (PH3/PH4) pointer-resolution proof ===")
    # pointer sanity: sampled 8-byte words of .data.rel.ro. In the live dump
    # vtable/function pointers must reference the module mapping (bias..bias+
    # filesize); on disk they are scrambled. Chance for a random 64-bit value
    # to fall in a ~224 MB window is ~1e-11, so any consistent hit rate proves
    # the mapping; require live >> disk and live >= 5%.
    base, top = LOAD_BIAS, LOAD_BIAS + len(disk)
    def ptr_hits(buf):
        n_in = n_tot = 0
        for off in range(0x800, 0x13B5C88 - 8, 0x8000):
            for k in range(0, 0x100, 8):
                v = struct.unpack_from("<Q", buf, off + k)[0]
                if v == 0:
                    continue
                n_tot += 1
                if base <= v < top:
                    n_in += 1
        return n_in, n_tot
    lin, ltot = ptr_hits(d3)
    din, dtot = ptr_hits(disk[0xC099210:0xC099210 + 0x13B5C88])
    lr, dr = lin / max(ltot, 1), din / max(dtot, 1)
    log(f"  .data.rel.ro words pointing into module range: live {lin}/{ltot} "
        f"({100 * lr:.1f}%) vs disk {din}/{dtot} ({100 * dr:.1f}%) [chance ~1e-11]")
    if lr < 0.05 or lr < dr * 10:
        fail("live PH3 pointers do not reference the module mapping")
    # dump4 first page is the pristine file page shared with PH3 tail
    same = bool((d4[:0x4E0] == disk[0xD457000:0xD4574E0]).all())
    log(f"  dump4[:0x4e0] == disk (pristine shared page): {same}")
    if not same:
        fail("dump4 head page mismatch")
    same_frac = float((d4 == disk[0xD457000:0xD457000 + len(d4)]).mean())
    log(f"  dump4 vs disk identical byte fraction: {same_frac * 100:.1f}% "
        f"(rest = resolved .got/.data pointers)")


def build(elf, disk, dumps, zero_ranges):
    log("=== [5] building libUnreal.full.so ===")
    out = np.array(disk, copy=True)
    regions = []

    # S1: PH1 — keep disk page0 (header), splice live everywhere else in
    # [0x1000, 0x19a7000). Identical pages are no-ops; zeroed .rodata and the
    # two partially-zero pages (0x5d000, 0xb26000) get the live plaintext.
    d1 = dumps["ph1"]
    n_diff = int((out[0x1000:0x19A7000] != d1[0x1000:]).sum())
    out[0x1000:0x19A7000] = d1[0x1000:]
    regions.append({"file_offset": 0x1000, "end": 0x19A7000, "size": 0x19A7000 - 0x1000,
                    "source": "dump1", "dump_offset": 0x1000,
                    "changed_bytes": n_diff,
                    "note": "PH1 r-- ; live==disk on metadata pages, recovers "
                            "disk-zeroed .rodata (~13.7MB); disk ELF header kept"})
    log(f"  [0x1000,0x19a7000)   <- dump1  (changed {n_diff:#x} bytes, "
        f"{n_diff / 1e6:.2f} MB recovered .rodata)")

    # S2: PH2 r-x — full splice of decrypted code.
    d2 = dumps["ph2"]
    a, b = 0x19A7000, 0x19A7000 + 0xA6F2210  # PH2 filesz extent exactly
    out[a:b] = d2[0:b - a]
    regions.append({"file_offset": a, "end": b, "size": b - a, "source": "dump2",
                    "dump_offset": 0, "changed_bytes": b - a,
                    "note": "PH2 r-x .text; disk was inner-encrypted (H=8.0), "
                            "live is decrypted UE4 code (H~6.7)"})
    log(f"  [{a:#x},{b:#x}) <- dump2  ({(b - a) / 1e6:.2f} MB decrypted code)")

    # S3: PH3 — full splice of .data.rel.ro etc. with resolved pointers.
    d3 = dumps["ph3"]
    a, b = 0xC099000, 0xC099000 + 0x13BE2D0  # PH3 filesz extent
    out[a:b] = d3[0:b - a]
    regions.append({"file_offset": a, "end": b, "size": b - a, "source": "dump3",
                    "dump_offset": 0, "changed_bytes": b - a,
                    "note": "PH3 .data.rel.ro; disk held scrambled pointers, "
                            "live holds load-bias-resolved pointers"})
    log(f"  [{a:#x},{b:#x}) <- dump3  ({(b - a) / 1e6:.2f} MB resolved data)")

    # S4: PH4 filesz — resolved .got/.data from dump4 (skip the shared
    # pristine page [0xd457000,0xd4574e0) already taken from dump3).
    d4 = dumps["ph4"]
    a, b = 0xD4574E0, 0xD46A7A0  # PH4 filesz extent (ends where .comment starts)
    n_diff = int((out[a:b] != d4[a - 0xD457000:b - 0xD457000]).sum())
    out[a:b] = d4[a - 0xD457000:b - 0xD457000]
    regions.append({"file_offset": a, "end": b, "size": b - a, "source": "dump4",
                    "dump_offset": a - 0xD457000, "changed_bytes": n_diff,
                    "note": "PH4 .got/.data; live resolves scrambled disk pointers"})
    log(f"  [{a:#x},{b:#x}) <- dump4  (changed {n_diff:#x} bytes)")

    with open(OUT, "wb") as f:
        f.write(out.tobytes())
    log(f"  wrote {OUT} ({len(out)} bytes)")
    return out, regions


def validate(out, elf, oncreate_foff, zero_ranges):
    log("=== [6] validation ===")
    ok = True

    # 6a. ELF still parses
    e2 = ELF(out)
    log(f"  ELF magic OK, machine={e2.e_machine} (183=AARCH64), phnum={e2.e_phnum}, "
        f"shnum={e2.e_shnum}, shstrndx={e2.e_shstrndx}")
    for p in e2.ph:
        if p[0] == 1 and p[2] + p[5] > len(out):
            log("  PH extends past EOF: FAIL"); ok = False
    named = [n for n in e2.sec_names if n]
    log(f"  sections named: {named}")
    if ".data.rel.ro" not in named or ".got.plt" not in named:
        ok = False

    # 6b. entropy of formerly-encrypted r-x region
    h_rx = entropy(out[0x19A7000 + 0x100000:0x19A7000 + 0x2000000])
    h_rx2 = entropy(out[0x8000000:0x8400000])
    for tag, h in (("r-x @+16MB", h_rx), ("r-x @+100MB", h_rx2)):
        verdict = "OK" if 5.5 <= h <= 7.0 else "OUT OF RANGE"
        log(f"  entropy {tag}: H={h:.3f} (expect 5.5-7.0) {verdict}")
        if not (5.5 <= h <= 7.0):
            ok = False

    # 6c. ANativeActivity_onCreate prologue in reconstructed file
    b = out[oncreate_foff:oncreate_foff + 16].tobytes()
    w0 = struct.unpack_from("<I", b)[0]
    good = (w0 & 0xFF0003FF) == 0xD10003FF or ((w0 & 0xFF) == 0xA9 and ((w0 >> 8) & 0x1F) == 0x1D)
    log(f"  ANativeActivity_onCreate @{oncreate_foff:#x}: {b[:8].hex()} "
        f"prologue={'OK' if good else 'FAIL'}")
    if not good:
        ok = False

    # 6d. UE4 markers in reconstructed text/data
    raw = out.tobytes()
    for m in UE4_MARKERS:
        pos = raw.find(m)
        where = ""
        if pos >= 0:
            where = f"@file {pos:#x}"
        log(f"  marker {m.decode():14s}: {'FOUND ' + where if pos >= 0 else 'absent'}")
        if pos < 0:
            ok = False

    # 6e. coverage accounting
    total = len(out)
    ph2 = 0xA6F2210
    ph3 = 0x13BE2D0
    ph4 = 0xD46A7A0 - 0xD4574E0
    ph1_zero = sum(b - a for a, b in zero_ranges)
    ph1_extra = (0x1000 + 0x1760 + 0x104)  # page0-excluded diff bytes approx by pages
    live_recovered = ph1_zero + 0x1000 * 2 + ph2 + ph3 + ph4
    cache_opt = 0xD98E0
    log(f"  coverage: total={total / 1e6:.2f} MB")
    log(f"    recovered-from-live (was encrypted/zeroed): {live_recovered / 1e6:.2f} MB "
        f"({100 * live_recovered / total:.1f}%)")
    log(f"    disk plaintext (ELF/meta/eh_frame/comment/shstrtab...): "
        f"{(total - live_recovered - cache_opt) / 1e6:.2f} MB "
        f"({100 * (total - live_recovered - cache_opt) / total:.1f}%)")
    log(f"    still encrypted (.cache_opt, non-loaded): {cache_opt / 1e6:.2f} MB "
        f"({100 * cache_opt / total:.1f}%)")
    log(f"    verified-plaintext total: {100 * (total - cache_opt) / total:.1f}% of file")
    cov = {
        "total_file_bytes": total,
        "recovered_from_live_bytes": live_recovered,
        "recovered_from_live_pct": round(100 * live_recovered / total, 2),
        "disk_plaintext_bytes": total - live_recovered - cache_opt,
        "still_encrypted_bytes": cache_opt,
        "still_encrypted": [{"file_offset": 0xD46AD66, "end": 0xD544646,
                             "size": cache_opt, "section": ".cache_opt",
                             "reason": "non-loaded NCGuard cache section; no PT_LOAD "
                                       "covers it and no dump maps it"}],
        "verified_plaintext_pct": round(100 * (total - cache_opt) / total, 2),
    }
    return ok, cov


def main():
    disk = np.memmap(DISK, dtype=np.uint8, mode="r")
    dumps = {k: np.memmap(p, dtype=np.uint8, mode="r") for k, (p, _) in DUMPS.items()}
    log(f"inputs: disk={len(disk):#x} dumps=" +
        " ".join(f"{k}={len(v):#x}" for k, v in dumps.items()))

    elf = ELF(disk)
    log(f"disk ELF: type={elf.e_type} machine={elf.e_machine} entry={elf.e_entry:#x} "
        f"loads={len(elf.loads)}")

    ok1 = verify_ph_coverage(elf, disk, dumps)
    zero_ranges = verify_d1(disk, dumps["ph1"])
    oncreate_foff = verify_d2(elf, disk, dumps["ph2"])
    verify_d3_d4(elf, disk, dumps["ph3"], dumps["ph4"])
    if not ok1:
        fail("PT_LOAD coverage verification failed")

    out, regions = build(elf, disk, dumps, zero_ranges)
    ok, cov = validate(out, elf, oncreate_foff, zero_ranges)

    rec = {
        "load_bias_at_dump": hex(LOAD_BIAS),
        "dump_map": {k: {"file": os.path.basename(p), "dump_size": len(dumps[k]),
                         "file_offset": off,
                         "file_end": off + len(dumps[k])} for k, (p, off) in DUMPS.items()},
        "spliced_regions": regions,
        "kept_from_disk": [
            {"file_offset": 0, "end": 0x1000,
             "reason": "ELF header: live e_type/e_entry/e_shoff junked by protector"},
            {"file_offset": 0xD46A7A0, "end": 0xD46AD66, "section": ".comment"},
            {"file_offset": 0xD46AD66, "end": 0xD544646, "section": ".cache_opt",
             "reason": "still encrypted (H=8.0), non-loaded"},
            {"file_offset": 0xD544646, "end": len(disk),
             "reason": ".shstrtab + section headers (plaintext)"},
        ],
        "coverage": cov,
    }
    with open(MAP, "w") as f:
        json.dump(rec, f, indent=2)
    log(f"wrote {MAP}")
    log(f"RESULT: {'PASS' if ok else 'FAIL'}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
