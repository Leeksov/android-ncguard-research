# libUnreal (AION 2 UE4) — reconstruction of the fully-decrypted game binary

Date: 2026-10-06. Tooling: `scripts/rebuild_unreal.py` (numpy memmap, reusable,
self-verifying; same playbook as `scripts/rebuild_ncgm.py`).

## TL;DR

- `unpacked/libUnreal.full.so` (223,628,896 B) = disk `libUnreal.dec.so` with the
  four live mapping dumps spliced in. **99.6 % of the file is now verified
  plaintext code/data**; the only remaining ciphertext is `.cache_opt`
  (891 KB, non-loaded, not mapped by any PT_LOAD → no dump can ever cover it).
- The 175 MB r-x segment (PH2, inner-encrypted on disk at H=8.0) is now real UE4
  ARM64 code at H≈6.8–6.9. Proof: dynsym export `ANativeActivity_onCreate`
  (va 0x5ce9ae0) decodes as `sub sp,sp,#0xA0; stp x29,x30,[sp,#0x50]; …`;
  125/130 dynsym exports in .text start with a valid AArch64 prologue instruction
  (vs 5/130 when the same check is run on the disk ciphertext).
- `ANativeActivity_onCreate`: **present in dynsym, prologue OK** in the
  reconstructed file (disk bytes were H=7.95 ciphertext).
- UE4 markers verified in the reconstructed image: `UE4`, `/Engine/`,
  `UnrealEngine`, `Unreal`, `FApp`, `LLM`, `AION` (see table below).

## Artifacts

| file | bytes | role |
|---|---|---|
| `unpacked/libUnreal.dec.so` | 223,628,896 (0xd544e60) | extracted-from-disk module; valid ELF/PHDR/dynamic/dynsym/sections |
| `unpacked/libunreal_live/seg_000_753120c000-7532bb3000` | 26,898,432 (0x19a7000) | live dump, PH1 mapping (r--p @0) |
| `unpacked/libunreal_live/seg_000_7532bb7000-753d2aa000` | 175,058,944 (0xa6f3000) | live dump, PH2 mapping (r-xp @0x19a7000) |
| `unpacked/libunreal_live/seg_000_753d2ad000-753e66c000` | 20,705,280 (0x13bf000) | live dump, PH3 mapping (r--p @0xc099000) |
| `unpacked/libunreal_live/seg_000_753e66f000-753e683000` | 81,920 (0x14000) | live dump, PH4 mapping (rw-p @0xd457000) |
| `unpacked/libUnreal.full.so` | 223,628,896 | **reconstructed ELF** (output) |
| `unpacked/unreal_recovered_regions.json` | — | machine-readable region/source/coverage map |

Load bias at dump time: **0x753120c000** (dump filenames + pointers inside the
dumps agree). Module span in memory: bias … bias+0xd544e60.

## Task 1 — dump coverage vs program headers

Parsed from `libUnreal.dec.so` (e_phoff 0x40, 10 PHDRs, 4 × PT_LOAD). Mapping
windows are page-rounded (`map_off = p_offset & ~0xfff`,
`map_end = (p_offset+p_filesz+0xfff) & ~0xfff`):

| PT_LOAD | p_offset | p_filesz | mapping window | flags | covering dump | match |
|---|---|---|---|---|---|---|
| PH1 | 0x0 | 0x19a698c | [0x0, 0x19a7000) | r-- | seg…120c000 (0x19a7000 B) | exact |
| PH2 | 0x19a7000 | 0xa6f2210 | [0x19a7000, 0xc09a000) | r-x | seg…2bb7000 (0xa6f3000 B) | exact |
| PH3 | 0xc099210 | 0x13be2d0 | [0xc099000, 0xd458000) | rw (dumped r--p) | seg…d2ad000 (0x13bf000 B) | exact |
| PH4 | 0xd4574e0 | 0x132c0 | [0xd457000, 0xd46b000) | rw | seg…e66f000 (0x14000 B) | exact |

Each live dump covers exactly one PT_LOAD's file range, page-exactly. PH3/PH4
p_offsets are not page-aligned, so the dumps start one page earlier than the
section offsets — that's why the claimed offsets 0xc099000 / 0xd457000 are
correct *mapping* starts while 0xc099210 / 0xd4574e0 are the *section* starts.

Overlaps (one page each, resolved during the build):
- @0xc099000: dumps 2/3. Bytes [0xc099000,+0x210) agree everywhere (== disk,
  PH2's true tail). Past 0xc099210 (PH2 filesz end) dump2 shows the *pristine
  disk* image — the protector maps full file pages — while dump3 holds the
  resolved live PH3 content. **Dump3 wins** for [0xc099000, 0xc09a000).
- @0xd457000: dumps 3/4 share the first page of PH4's mapping. Dump3's view has
  PH3's live-resolved tail ([0xd457000,+0x4e0)), dump4's view is the pristine
  file page. **Dump3 wins** for the PH3 tail; dump4 is used from 0xd4574e0.

VA⇄file-offset deltas (vaddr − p_offset): PH1 0x0, PH2 0x4000, PH3 0x8000,
PH4 0xc000. The reconstruction works entirely in file offsets.

## Task 2 — splice plan (what went into libUnreal.full.so)

| file range | size | source | why |
|---|---|---|---|
| [0x0, 0x1000) | 4 KB | **disk** | live header junkes e_type/e_entry/e_shoff (protector) |
| [0x1000, 0x19a7000) | 25.7 MB | dump1 | identical pages are no-ops; recovers the disk-zeroed .rodata pages in [0x5d000,0xb09000) (11.2 MB of zero pages; 7,954,197 bytes actually changed) |
| [0x19a7000, 0xc099210) | 167.0 MB | dump2 | PH2 inner-encrypted on disk (H=8.0, 0.398 % bytes match live) → decrypted UE4 code |
| [0xc099000, 0xd4574e0) | 20.7 MB | dump3 | PH3 `.data.rel.ro`: disk holds scrambled pointers, live holds resolved ones |
| [0xd4574e0, 0xd46a7a0) | 76 KB | dump4 | PH4 .got/.data: live resolves scrambled disk pointers (10,654 B changed) |
| [0xd46a7a0, 0xd46ad66) | 1.5 KB | disk | `.comment` (LLD 14.0.6 / clang 9.0.9), not loaded |
| [0xd46ad66, 0xd544646) | 891 KB | disk | `.cache_opt` — **still encrypted** (H=8.0), non-loaded |
| [0xd544646, EOF) | 4.4 KB | disk | `.shstrtab` + 28 section headers (plaintext) |

Kept-disk regions outside the splice windows verified byte-identical after the
build. Non-spliced areas == disk exactly (asserted by the script's page/anchor
checks and re-verified independently).

## Task 3 — validation

- **ELF parses**: magic OK, e_machine 183 (AArch64), 10 PHDRs all within EOF,
  28 section headers parse, names include `.gnu.version`, `.gnu.hash`,
  `.dynstr`, `.rela.dyn`, `.relr.dyn`, `.rela.plt`, `.gcc_except_table`,
  `.eh_frame_hdr`, `.eh_frame`, `.data.rel.ro`, `.dynamic`, `.got.plt`,
  `.comment`, `.cache_opt`, `.shstrtab` (`.dynsym` name is stripped from its
  shdr but the table itself is intact — lookup works).
- **r-x entropy**: disk PH2 sampled at +0 MB/+16 MB: H=8.0. Reconstructed file:
  H=6.872 @file+16 MB, H=6.826 @file+~128 MB — inside the 5.5–7.0 plaintext-code
  band. PH3 sampled: disk H≈2.3–3.9 (scrambled-pointer data), live H≈2.6–4.3.
- **`ANativeActivity_onCreate`** (dynsym[642], va 0x5ce9ae0, size 0x254 → file
  0x5ce5ae0): live bytes `ff 83 02 d1 | fd 7b 05 a9 | fd 43 01 91 | f9 33 00 f9`
  = `sub sp,sp,#0xA0` / `stp x29,x30,[sp,#0x50]` / `add x29,sp,#0x50` /
  `str x25,[sp,#0x10]` — textbook ARM64 prologue. Disk bytes at the same offset:
  `f16438d7…` (H=7.95).
- **Global prologue sweep**: 125/130 dynsym exports pointing into .text begin
  with a recognizable AArch64 instruction (stp x29/x30 pair, sub sp, adrp,
  movz/movk, ret, b/bl, …); the same sweep over the disk ciphertext gives 5/130.
  Exported JNI names confirm UE4/NCSoft origin:
  `Java_com_epicgames_unreal_GameActivity_*`, `Java_com_epicgames_unreal_MediaPlayer14_*`,
  `Java_com_ncsoft_android_mop_unreal_NcOneStore*`, `…_NcCampaign*`, `…_NcPlatform*`, …
- **UE4 markers** (first hit in reconstructed file):

  | marker | file offset | in region |
  |---|---|---|
  | `UE4` | 0xce18d | PH1 recovered .rodata (disk-zeroed) |
  | `/Engine/` | 0x12610d | PH1 recovered .rodata |
  | `UnrealEngine` | 0x12b029 | PH1 recovered .rodata |
  | `Unreal` | 0x7889 | PH1 disk plaintext |
  | `LLM` | 0x299703 | PH1 recovered .rodata |
  | `FApp` | 0x20eaf6 | PH1 recovered .rodata |
  | `AION` | 0x822b1 | PH1 disk plaintext |

- **Pointer-resolution proof for PH3**: sampled 8-byte words of `.data.rel.ro`:
  live **13,288/16,475 (80.7 %)** point into [bias, bias+filesize); disk 0/16,425.
  Chance ≈ 1e-11 → the dump3⇄file mapping is proven by internal pointers.
- **dump1 identity proof**: 11/11 anchors at the same file offset (ELF magic,
  .gnu.version, .gnu.version_r, .gnu.hash, .dynstr, .rela.dyn, .relr.dyn,
  .rela.plt, .gcc_except_table, .eh_frame_hdr, .eh_frame), plus 3,836 identical
  pages. Page-level classification of PH1: 3,836 identical / 2,728 disk-zero /
  3 special (page0 header junk; 0x5d000 and 0xb26000 = partial pages where live
  fills disk-zero .rodata without touching non-zero disk bytes — asserted).

## Task 4 — coverage map

| category | bytes | % of file |
|---|---|---|
| recovered from live dumps (was inner-encrypted or disk-zeroed) | 207,017,888 | 92.6 % |
| disk plaintext (ELF hdr, dynsym/dynstr/rela/relr, .eh_frame*, .dynamic, .got.plt shared page, .comment, .shstrtab, shdrs) | 15,719,904 | 7.0 % |
| still encrypted (`.cache_opt`, non-loaded; no PT_LOAD ⇒ unrecoverable from module dumps) | 891,104 | 0.4 % |
| **verified plaintext total** | **222,737,792** | **99.6 %** |

Every byte of every PT_LOAD's file extent is now plaintext (code, rodata, or
resolved data). The 0.4 % remainder is a non-loaded NCGuard cache blob; it
doesn't affect static analysis of the module.

Machine-readable map: `unpacked/unreal_recovered_regions.json`.

## Caveats

- Spliced PH3/PH4 pointers are baked to the dump-time load bias 0x753120c000
  (same trade-off accepted for libncgm.full.so). Rebase in IDA/Ghidra before
  cross-referencing absolute values, or use file-offset-based analysis.
- `.text`/`.rodata`/`.data` section *names* are stripped from their shdrs
  (sh_name == 0), so tools that disassemble by section flags need PHDR-based
  segmentation (IDA handles this fine).
- The r-x region was verified by entropy, prologue sweep, markers and pointer
  coherence — no full ARM64 disassembly pass was run over all 167 MB.
