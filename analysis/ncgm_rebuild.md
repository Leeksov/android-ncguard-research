# NCGuard libncgm — reconstruction of the inner-decrypted module

Date: 2026-10-06. Tooling: `scripts/rebuild_ncgm.py` (pure python, reusable, self-verifying).

## Artifacts

| file | bytes | role |
|---|---|---|
| `unpacked/libncgm.dec.so` | 10,355,080 | outer-decrypted module (valid ELF/PHDR/dynamic; inner-protected regions) |
| `unpacked/libncgm.inner.rx.bin` | 8,761,344 (0x85b000) | live r-x dump of PH1 mapping |
| `unpacked/libncgm.inner.ro.bin` | 49,152 (0xc000) | live r-- dump of a **runtime region (not file-backed)** |
| `unpacked/libncgm.inner.rw.bin` | 491,520 (0x78000) | live rw dump of PH4 mapping — **still ciphertext** |
| `unpacked/libncgm.full.so` | 10,355,080 | **reconstructed ELF** (output) |
| `unpacked/recovered_regions.json` | — | region map: recovered / still-encrypted / zeroed-no-dump / unplaced |

## Dump-offset ⇄ file-offset formulas

Established by byte correlation (multiple 64-byte anchors each; all hits unique and
at the expected offset):

- **rx.bin: `file_offset = dump_offset` (identity).** 9/9 anchors match uniquely
  (.gnu.version 0x46568, .dynstr 0x62344, .rela.dyn 0xb5c58, .rela.plt 0x176930,
  .gcc_except_table 0x195860, .eh_frame_hdr 0x26278c, .eh_frame 0x28af68,
  __lcxx_override 0x84598c, PLT thunk area 0x845aa0; PLT tail [0x845aa0,0x85a4e0)
  fully identical). rx covers **file [0, 0x85a4e0)** = the entire PH1 r-x segment;
  rx[0x85a4e0:] is zero page-alignment padding.
- **rw.bin: `file_offset = dump_offset + 0x8e8000`.** 30/30 page anchors confirm.
  rw covers **file [0x8e8000, 0x95f4e8)** = PH4 private-data segment. Body is
  **byte-identical to the disk ciphertext** (H=8.0) — the private data was never
  inner-decrypted in memory at dump time (or was re-encrypted on the fly). rw
  contributes no plaintext.
- **ro.bin: no formula — it is not file-backed.** Sliding-window oracle over all
  51,928 R_AARCH64_RELATIVE relocs: for every candidate placement V0 (page-stepped
  across the whole image) the implied load base `(value − addend)` has no consistent
  winner (best 240/2651 = chance level). It also contains no .ncgmver string and no
  byte sequence found anywhere in the disk file. Content: JNI method-name cache,
  `NCGM_FEEDBACK` strings, live timestamps (dump time), pointers clustering at
  `0x75d4c3xxxxx/0x75d52xxxxx` → module load bias at dump ≈ **0x75d4c00000**
  (file 0x0 mapped at 0x75d4c00000; PH1 vaddr==offset). Verdict: runtime anonymous
  r-- allocation of the NCGuard runtime; **not spliced** into the ELF.

Note on the "VA == file offset" assumption: true only for PH1 (vaddr 0, offset 0).
PH2/PH3/PH4 have vaddr = offset + 0x4000 / +0x8000 / +0x74000. All formulas above are
in file offsets and unaffected.

## What the dumps actually recover (correcting the input brief)

| file range | size | on disk | in rx dump | disposition in full.so |
|---|---|---|---|---|
| 0x0 – 0x1b0d9c | 1.75 MB | plaintext ELF/dynsym/dynstr/rela/gcc_except | identical | disk bytes kept |
| **0x1b0d9c – 0x26278c** | **0.73 MB** | **all zeros** (zeroed .rodata; not mentioned in brief) | **decrypted .rodata (H=7.07)** | **recovered from rx** |
| 0x26278c – 0x345860 | 0.93 MB | plaintext .eh_frame_hdr/.eh_frame | identical | disk bytes kept |
| 0x345860 – 0x347280 | 0x1420 | plaintext code head | identical | disk bytes kept |
| **0x347280 – 0x84598c** | **5.24 MB** | inner-ciphertext | **decrypted code (H=6.77)** | **recovered from rx** |
| 0x84598c – 0x85a4e0 | 0x14b64 | plaintext __lcxx_override + PLT | identical | disk bytes kept |
| 0x85a4e0 – 0x8e8000 | 0.58 MB | 90% zeros (H=0.95); .data.rel.ro zeroed, .got.plt 62% zeros, **.init_array/.fini_array zeroed** | **no dump covers this** | left as-is (unrecoverable) |
| 0x8e8000 – 0x95f4e8 | 0.49 MB | inner-ciphertext (private data) | rw dump = same ciphertext | left as-is (**still encrypted**) |
| 0x95f4e8 – EOF | 0.51 MB | zeros + section headers/shstrtab | — | disk bytes kept |

Corrections vs. the brief:
- Encrypted code is **0x347280–0x84598c**, not 0x345860–0x845860. The .text head
  (0x345860–0x347280) is plaintext on disk, and the tail 0x845860–0x84598c is also
  encrypted on disk (decrypted in rx: real ARM64 interleaved with `1f 20 03 d5` NOP
  padding; boundary confirmed exactly at 0x84598c where __lcxx_override matches).
- Additionally **0x1b0d9c–0x26278c was zeroed on disk** (section header for it was
  stripped too) and is recovered decrypted from rx.
- The zero-coincidence islands inside 0x1b1000–0x262789 in the earlier diff scan are
  zero holes of the decrypted .rodata (disk there is 100% zeros).

## Validation results (script section [5])

- ELF parses: magic OK, e_machine=183 (AARCH64), 10 program headers all in bounds,
  dynamic section parses (27 entries). `file(1)` confirms
  `ELF 64-bit LSB shared object, ARM aarch64, dynamically linked, stripped`.
- Entropy: code region H=6.767 (expected 5.5–6.8 ✓); decrypted .rodata H=7.07
  (expected higher than code — embedded 64-bit pointers ✓). No all-zero 4K pages
  inside either recovered region → fully decrypted, no demand-zero holes.
- **JNI_OnLoad @ 0x39e024 is real code now**: `ff 03 01 d1` sub sp,sp,#0x40 /
  `fd 7b 01 a9` stp x29,x30,[sp,#0x10] / `f5 13 00 f9` str x21,[sp,#0x20] /
  `f4 4f 03 a9` stp x20,x19,[sp,#0x30] / `fd 43 00 91` add x29,sp,#0x10 /
  `55 d0 3b d5` mrs x21,tpidr_el0 (stack canary) — textbook guarded prologue.
  JNI_OnUnload @ 0x39e1a8: `sub sp,sp,#0x30; stp x29,x30,[sp,#0x10]; … mrs x21,tpidr_el0` likewise.
  On disk both functions were inner-ciphertext (disk@0x39e024 = `db7ffee3…`, H≈8).
  llvm-objdump won't disassemble by address because the section headers were
  stripped by the packer — load at base 0 and define the
  .text range 0x345860–0x84598c manually in IDA.
- .ncgmver: **"2026.09.02.7d5b59af" is plaintext on disk** at 0x8e7648 (kept in
  full.so). It is **absent from every dump** — rw (which covers that file area)
  still holds ciphertext there.

## Coverage

| category | bytes | % of file |
|---|---|---|
| live-decrypted (from rx) | 5,964,028 | 57.6% |
| disk plaintext (ELF/PHDR, dynsym/dynstr, rela*, .eh_frame*, code head, PLT, .dynamic, .ncgmver, shdrs) | 3,321,988 | 32.1% |
| zeroed on disk, no dump (.data.rel.ro/.got/.init_array/.fini_array) | 580,384 | 5.6% |
| still inner-encrypted (PH4 private data, confirmed by rw) | 488,680 | 4.7% |
| **ground-truth total** | **9,286,016** | **89.7%** |

**Code coverage is effectively 100%** (all of .text 0x345860–0x84598c is now plaintext).

## Anomalies / not recovered

1. **PH4 private data 0x8e8000–0x95f4e8 stays encrypted.** The live rw dump is the
   same ciphertext as disk → the region is decrypted on demand (per-page) and was
   re-encrypted/never open at dump time. To capture it: hook the module's page
   decryptor (or dump via the rx region's own accessor) instead of raw process memory.
2. **File range 0x85a4e0–0x8e8000 was never dumped** (.data.rel.ro zeroed by packer,
   .got.plt mostly zeroed, .init_array(8B)/.fini_array(16B) zeroed). The GOT would
   have contained resolved libc/art pointers — worth a targeted re-dump of that
   mapping (it is the PH2/PH3 rw mappings: vaddr 0x85e4e0 file 0x85a4e0, and
   vaddr 0x8e9aa8 file 0x8e1aa8).
3. **ro.bin is unplaced** — runtime anonymous r-- region (JNI cache / feedback
   strings / live timestamps). Useful as intel (NCGuard runtime behaviour), not as
   file content. If it is in fact the on-demand-decrypted view of part of PH4, only
   capturing PH4 plaintext will prove it.
4. **Load bias at dump: 0x75d4c00000** (from pointer clusters in ro.bin); ro's
   second pointer cluster (0x75d52xxxxx) maps to file offsets 0x62xxxx–0x76xxxx —
   i.e. pointers into .dynstr/.eh_frame — consistent with the same base.
5. **.init_array/.fini_array zeroed on disk and not in any dump** → static
   constructors won't auto-run under IDA; use the exported JNI_OnLoad/JNI_OnUnload
   (dynsym) as entry points. DT_INIT_ARRAY=0x8d9fa0 sz 8, DT_FINI_ARRAY=0x8d9f90 sz 0x10.

## Reproduce

```
python3 scripts/rebuild_ncgm.py    # re-verifies anchors, rebuilds, validates; exit 0 = PASS
```

Re-running is idempotent; `unpacked/recovered_regions.json` is rewritten each run.
