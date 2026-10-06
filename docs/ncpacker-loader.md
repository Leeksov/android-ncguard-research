# libncgp.so — NCPacker loader analysis (AION 2 Android, com.ncsoft.aion2 v1.0.51)

Binary: `/Users/leeksov/Desktop/researches/android-aion2-research/apk/libs/libncgp.so`
ARM64 ELF, 8.7 MB, sha256 `f9a7d72ac5938310e7b243fdc0740b372ccd56e6e2d0e1cdf2a86b0c560ab266`.
Analyzed via IDA instance `cn4o` only. Helper tooling written for verification:
- `scripts/ncgp_native_harness.c` — maps the ELF's PT_LOADs and executes its own crypto
  routines natively on Apple Silicon (ground truth; enc/dec round-trip verified OK).
- `scripts/ncgp_dat_probe.c` — container-decrypt probe (results below).
- `scripts/ncgp_string_decrypt.py` — Unicorn emulation of the string cipher
  (agrees with native); **key corrected** to `xmmword_15FF20||xmmword_1601D0`.
- `scripts/ncgp_emulate_strings.py` — Chomper emulation of the whole `.init_array`
  with a memory-write watch on the string/key region and live `sub_5998B4`
  decrypt tracing (used to prove no runtime key/IV remap exists).
- `scripts/ncgp_emulate_payloads.py` — Chomper emulation with a full JNIEnv/JavaVM
  mock + hooks on the payload crypto (KDF/index/cryptor); scaffold for recovering
  the payload master key (see §5/§9).

## 0. Executive summary

- libncgp.so = **static OpenSSL 3.x** (~20k/26k functions; the AES strings
  `aes_v8_decrypt`, `AES_set_decrypt_key`, `aes_v8_xts_decrypt`, `armv8_aes_gcm_decrypt`
  and the `"%s decrypt_init:%s"` / `"%s decrypt:%s"` format strings **all belong to
  OpenSSL** — the latter are `crypto/evp/asymcipher.c` error strings referenced by
  `EVP_PKEY_encrypt_init` 0x3D14A8 / `EVP_PKEY_decrypt` 0x3D1CCC) + **a custom NCGP
  crypto/obfuscation library** (`0x592090–0x599AE8`) that is NOT AES and carries no
  standard cipher constants.
- **Payload crypto = the custom NCGP cipher**, not OpenSSL AES. Generic blob
  cryptor: `sub_5C0D80` (key = 32-byte master key XOR-folded with the blob *name*,
  IV taken from state at `state+4+(state[0]%26)`); drivers: `sub_5C07E0`
  (file/memory reader + decrypt), `sub_5C09C8` (name→{offset,size,key-material} hash-map
  lookup — the container index). The `.dat` files have **no plaintext header**; sizes
  are not 16-byte aligned (trailing tag bytes); first/last 3–4 bytes of head/tail are
  related (see §5).
- All NCGP strings are **encrypted at rest**, decrypted through one choke point
  (`sub_5998B4`/`sub_599968`) using key material embedded in `.rodata` (§4). Key/IV
  located and the cipher re-executed both natively and under Unicorn; **the full
  string table is recovered** (295 strings, `artifacts/ncgp_strings.txt`). The
  earlier "garbage plaintext" was a key-layout misread, not a runtime remap (§4).
- Loader self-code is **control-flow-flattened** with a stub/dispatch table at the
  start of the file; decompiler output in the JNI/engine region (`0x2E0000–0x36xxxx`)
  is unreliable; the findings below were cross-checked at instruction level and by
  native execution.
- Library loading hooks: a **0xF8-byte hook object** (allocator `sub_5BAE14`, init
  `sub_5BBFE4`) stores `&dlopen` at **object+224** — the original-function slot of a
  dlopen/android_dlopen_ext hook. Hook driver: `sub_5BA1CC` (0x740) → `sub_5BE204`
  (builds a vector of 64-byte hook records) → `sub_5BAEF4`/`sub_5BAFF4` (dlsym by
  decrypted name). `NCGPDexLoader_FindLibrary` is the Java-facing half of the
  ClassLoader redirection.
- Anti-analysis: thread self-renaming via `prctl(PR_SET_NAME)` with a random
  decrypted name (`sub_599338`), `dladdr`+`pthread_create` monitor bootstrap
  (`sub_302360`, `sub_3022FC`), `inotify_init`, `fork`/`execve`, `getauxval`,
  `__system_property_get` imports; `/proc/self/maps`, `/proc/self/cmdline`,
  `/proc/%d` strings present (used via obfuscated addressing, no plain xrefs).
- `.ncgpver` (0x653AE8) = **`2026.07.23.db444dff`**.

## 1. Version identifiers

| item | address (vaddr == file off) | value |
|---|---|---|
| `.ncgpver` section | 0x653AE8 | `2026.07.23.db444dff\0` |
| OpenSSL-style alg-name table | 0x186000–0x1860A0 | `DDPEMP, CMP, BMP, OGRNIP, NCGP, SEP, RSAES-OAEP, BITWRAP, SETWRAP, OCTWRAP, SEQWRAP, AES-128-WRAP, AES-256-WRAP, DES3-WRAP, AES-192-WRAP, X9_62…` — **NCGP registered its custom cipher as a named algorithm** (entry at 0x186017) |
| self-name strings | 0x7F424, 0x8FF63 | `libncgp.so` |
| dlsym-name strings | 0x7BB11 `android_dlopen_ext`, 0x7D13F `dlopen` | used for runtime resolution (hooking) — referenced via data, not PLT |

## 2. JNI surface

| export | address | behavior |
|---|---|---|
| `JNI_OnLoad` | **0x34824C** (0x420) | flattened. Callees (BL targets): `sub_340180` (string path-builder), `sub_3171F0`, `sub_3314A0` (stores to ctx+32256), `sub_314918`, `sub_33D354`, `sub_347974`, `sub_326148`, `sub_327858`, `sub_321844`, `sub_3288C8`. Address is taken ( RegisterNatives-style ) inside `sub_30D50C` at 0x348248, invoked with `JavaVM **(ctx+23576)` |
| `JNI_OnUnload` | 0x349494 (0x4) | empty `RET` |
| `Java_com_ncsoft_ncgp_NCGPDexLoader_FindLibrary` | **0x349600** (0x34) | `*(a4+7680) = x28` — writes the resolved library path into the caller's object (field at +7680 of the `FindLibrary` request). Reached via wrapper `sub_32F390` (which calls it at 0x3495fd with `*(ctx+10256)`) |

`NCGP.Init(Object[])` / `NCGP.Load()` have **no static exports** → bound via
`RegisterNatives` during `JNI_OnLoad` (exact registration block unresolved — the
flattening hides the JNINativeMethod table; the method-name strings would be
decrypted at runtime through `sub_5998B4`).

JNI/reflection helper cluster (clean C++, 0x2A9F0C–0x2B8CCC) — dex/asset machinery:

| fn | addr | role |
|---|---|---|
| `sub_2A9F0C` | 0x2A9F0C | caches jmethodIDs for `ClassLoader.getResource`/`getResourceAsStream` — **the asset-open primitive** (assets/ncgp/*.dat are opened on the Java side and passed to native as byte buffers). Caller: `sub_2C41C8` |
| `sub_2B85B0` | 0x2B85B0 | `Class.forName` helper (caller `sub_2DE274`) |
| `sub_2B874C` | 0x2B874C | `getClass`/`getClassLoader`/`getDeclaredMethods` (caller `sub_2EF514`) |
| `sub_2B8A48` | 0x2B8A48 | `Field.get/set`, `getType` (callers `sub_2B88BC`, `sub_2DC140`) |
| `sub_2B8CCC` | 0x2B8CCC | `Constructor.newInstance`, `getParameterTypes/Count` (caller `sub_2F73E8`) |

JNI signature string table at 0x188440–0x1885E5.

## 3. Import surface (packing/RASP-relevant)

`android_dlopen_ext` 0x43DD918 · `dlopen` 0x43DD868 · `dlsym` 0x43DD8E8 · `dladdr`
0x43DD808 · `dlclose` 0x43DD898 · `mmap` 0x43DD8D0 · `mprotect` 0x43DDA48 · `munmap`
0x43DD8D8 · `syscall` 0x43DD910 (**no `ptrace` import** — ptrace would go through
`syscall` or dlsym) · `prctl` 0x43DD928 · `getauxval` 0x43DDA20 · `fork` 0x43DD850 ·
`execve` 0x43DD858 · `inotify_init` 0x43DD760 · `socket`/`connect` ·
`__system_property_get` · `getenv` · `pthread_create` · `readlink` · `fopen`/`open`/
`read` · `stat`/`fstat` · `getpid` · `uname`.

## 4. String-encryption system (call chain + key material — verified by native execution)

```
sub_5998B4(out_string, vector<uint8_t>*)                     0x5998B4  (thousands of sites)
  └─ sub_599968(in, len, flag=1, out)                        0x599968
       key  = rodata[0x15FF20:+16] || rodata[0x1601D0:+16]   (16 B from EACH site!)
       ├─ sub_596328(key, 32, ctx)                           0x596328  KDF
       │    perm v4=[5,14,7,11,4,0,6,2,13,9,10,3,12,8,1,15];
       │    mask table 0x1E540C, row=(key[12]&7)*144, col=(key[8]%24)*4
       │    v10=mask[0:16]^v4; v11=mask[16:32]^perm(key[16:32]) (TBL idx 0x15F1A8/0x15F1B0)
       │    └─ sub_593E2C(ctx, derived32, 32)                0x593E2C  schedule (ctx 0x304 B;
       │                                                     ctx+0x300 = 0x20 round/key tag)
       IV  = rodata[0x160860] (16 B) → copied to ctx+0x304 by caller
       └─ sub_5978D4(out, in, len, iv, ctx)                  0x5978D4  CBC, blocks processed
            └─ sub_596D58(dst, src, ctx)                    0x596D58  raw block op (inverse: sub_5964B0 0x5964B0)
```

Key material (all in `.rodata`, vaddr==file offset):

| what | address | bytes |
|---|---|---|
| **string key part 1** | 0x15FF20 (16 B) | `d5516eecd2ec594f04a7fc96343a485c` |
| **string key part 2** | 0x1601D0 (16 B) | `affd212e0dc037b8f67f3510730812e3` |
| CBC IV | 0x160860 (16 B) | `1e2f36445a6471879cafb4cedce2f004` |
| KDF mask table | 0x1E540C (1152 B) | 8×24 rotated 32-byte masks |
| more encrypted strings | 0x160A60, 0x15FF30(key-adjacent), 0x191EBA, 0x191ECA, 0x191EFA, 0x191F0A, 0x1936F8+0x193708 (32 B = `java.lang.Object`), 0x15FBD0, 0x15F880, 0x15F890, 0x1609A0 (thread names for §8), 0x15FF40 (16×0 pad for index hashing) | all AES-NCGP-CBC blobs |

**KEY CORRECTION (verified 2026-10-05, resolves the §9 "garbage" open item):**
the runtime string key is `xmmword_15FF20 || xmmword_1601D0` — **16 bytes from EACH
of the two distant sites**, i.e. `file[0x15FF20:+16] + file[0x1601D0:+16]`, passed
to `sub_596328` with len=32. The earlier analysis (and `ncgp_string_decrypt.py`
before the fix) used 32 contiguous bytes at 0x15FF20, which produced valid-looking
but wrong round-trips and garbage plaintext. **There is NO runtime key/IV remap**:
the cipher routines (0x593E2C/0x5964B0/0x596D58/0x5978D4/0x597774) contain zero
global data references (verified by operand scan), the key/IV/mask-table pages sit
in the R+X LOAD (no in-place rewrite possible; `.init_array` emulation under
Chomper logged **zero** writes to the whole 0x15F000–0x1E6C06 region), and
emulating the real `sub_5998B4` during all of `.init_array` reproduces exactly the
static result. Plaintext anchors: 0x1936F8 = `java.lang.Object` (NOT
NCGPDexLoader — `unk_425A480` has no plain xref readers), 0x1937D8 =
`dalvik.system.DexPathList`, 0x198029 = `dalvik.system.DexPathList$Element`
(→ the dex-injection target), thread names `DefaultDispatch` / `Okio Watchdog` /
`Background Job.` / `RenderThread`, dlsym names `fstat` / `dladdr`, JNI names
`loadClass` / `getParent` + signatures. Full table (295 strings):
`artifacts/ncgp_strings.txt` (`python3 scripts/ncgp_string_decrypt.py scan`).

Cipher identification: **custom 128-bit block cipher, 32-byte key**; no Te0/Td0/S-box/
rcon constants, no ARMv8-CE instructions; NEON/table implementation; `CMP ctx+0x300,
#0x1D` selects between two schedules. *Not* AES, *not* XTS: the CBC wrapper XORs
`D(c[i])` with the previous ciphertext block (and IV for block 0), processing the
buffer **backwards**. Claim "AES-XTS" from string names alone would be wrong — the
`aes_v8_*` symbols are OpenSSL's.

## 5. Packed-asset pipeline (ncge/ncgn/ncgp/ncgw .dat) — static map

Observed container facts (`apk/base_apk/assets/ncgp/`):

| file | size | size mod 16 | notes |
|---|---|---|---|
| ncge.dat | 2,168,436 | 4 | packed dex; first4=`1b7b50e6`, last4=`187b50e6` (share `7b50e6`) |
| ncgn.dat | 4,482,437 | 5 | packed libncgm_.so; first4=`0353db35`, last5..4=`0153db35` |
| ncgp.dat | 7,456 | 0 | params |
| ncgw.dat | 1,317 | 5 | index/whitelist |

Head/tail byte similarity across all three suggests keystream periodicity related to
file size (or repeated plaintext head/footer under the same keystream). **No plaintext
header — the index (name→offset/size) is itself encrypted** (the Windows NCPacker's
plaintext PackerInfoMeta does not apply here).

Pipeline (function → role):

```
sub_5C09C8(state, name, &rec)      0x5C09C8  container INDEX lookup
   · name ≤16 chars, padded with 0x15FF40 blob; hashed by sub_349DB8 (16 B)
   · djb2-fold (h=33*h+b) over 15 B, mix: (h+b15-0x4232CD73)^((...)>>16)
   · open-addressing hash map at state[7], size state[8] (unordered_map)
   · record 64 B: {next, hash, +20: name-hash(16), +36: key/iv(16), +52: qword}
   · returns rec = {+20(16B), +36(16B), +52(8B)} — sub_5C07E0 uses +0 as {u32 offset, u32 size}
sub_5C07E0(state, name, &out_len)  0x5C07E0  blob fetch + DECRYPT
   · sub_5C09C8 → {offset(v6), size(v8)}
   · source: if state+96 path string non-empty → std::ifstream open(sub_5BFDF0, mode 12),
     seekg(offset), read(buf, size); else memcpy from *(state+120)+offset (in-memory image)
   · sub_5C0D80(state, name, buf, size, 0)  → decrypt in place
sub_5C0D80(state, name, data, len, dir)   0x5C0D80  generic NCGP buffer cryptor
   · master key = 32 B at state+4
   · key'[i] = key[i] ^ name[i % strlen(name)]      (name-folded per-blob key)
   · sub_596328(key', 32, ctx772)
   · iv = state+4 + (state[0] % 26)                  (IV selector dword % 26)
   · dir odd → sub_597B74 (encrypt); dir even → sub_597D4C (decrypt)  [0x5C0D80: 0x5c0e8c/0x5c0e94]
```

So: **asset → (Java AssetManager via getResourceAsStream, or file path) → state object
(path @+96 / base ptr @+120, master key @+4, IV-select dword @+0, index hash-map @+56)
→ sub_5C07E0 → sub_5C0D80 → plaintext dex/ELF in memory** — the ELF is then loaded
in-memory (mmap/mprotect + manual relocation; the dlopen hook object redirects any
subsequent dlopen of the stub names).

Who builds the state object / master key: engine cluster `sub_33EE80` (0x340),
`sub_33F354` (0x3CC), `sub_33FC98` (0x160), `sub_341D08`, `sub_31CB54` — all allocate
the 0xF8 hook/crypto object via `sub_5BAE14`. The master key is itself stored
encrypted in the params blob (ncgp.dat) and decrypted through the §4 path at init
(init_array ctors 0x31FE90 `sub_3201BC`, 0x31C524, 0x3252B4 — the last decrypts the
32-byte `NCGPDexLoader`-class-name string into global `unk_425A480`).

Direction note (verified by decompiling `sub_597D4C`): the bulk-payload pair is
**CFB mode using the encrypt primitive `sub_5964B0`** — `sub_597D4C` computes
`P_i = C_i ^ E(C_{i-1})`, `P_0 = C_0 ^ E(IV)` (forward chaining on ciphertext; handles
arbitrary lengths, which explains why the `.dat` sizes are not 16-byte aligned).
`sub_597B74` is the matching CFB encryption direction (dir=1 in `sub_5C0D80`).
The string path (`sub_5978D4`) instead uses **CBC decryption** with the raw decrypt
primitive `sub_596D58` over block-aligned buffers, processed backwards.
`sub_598650` (0x1B4) is a MAC/check routine over the state (used right after crypt in
`sub_2FEE88`); `sub_598644` zeroizes.

Static key recovery for the .dat payloads was attempted with the embedded key
(`scripts/ncgp_dat_probe`): no valid magic at offset 0 for any IV variant (zero /
file-first-16 / embedded IV; both directions). The payload keys are the *name-folded*
per-blob keys from the runtime state — **recovering them statically requires
decrypting the params blob first (§9 open item)**. Note the string-layer key
(`xmmword_15FF20||xmmword_1601D0`, §4) is **NOT** the payload master key: exhaustive
KPA (name ∈ {`ncge`, `ncge.dat`, …}, KDF len ∈ {16,32}, IV = master[sel%26 .. +16]
for sel 0..25, CFB `sub_597D4C` and CBC `sub_5978D4`, all four .dat files) found no
magic. `ncgp.dat`/`ncgw.dat` are also not plain §4-path CBC/CFB blobs. Frida hook on `sub_5C0D80`
(0x5C0D80) dumps {name, key', IV} for every blob — recommended next step.

Chomper-based emulation (`scripts/ncgp_emulate_payloads.py`): full JNIEnv /
JavaVM mock (indexed vtable stubs → python dispatcher, tagged-pointer object
model, asset reads served from `apk/base_apk/assets/`), `.init_array` under a
libc-stub dispatcher, hooks on `sub_596328`/`sub_5C09C8`/`sub_5C0D80` logging every
KDF key / index lookup / {name, master key, IV}. Findings from driving it:

- **The exported `JNI_OnLoad` (0x34824c) is booby-trapped**: its first instruction
  is `BL 0x33e724`, and both paths out of 0x33e724 (`B.NE` on inherited flags →
  `__stack_chk_fail`, or fall-through → `std::string` dtor + `__stack_chk_fail`)
  terminate unconditionally. The real body starts at **0x348250**; the loader
  rewrites the entry's first 8 bytes at runtime before ART calls it (the patch
  value could not be captured — the patch store's inputs are produced by the
  hook-install path that only succeeds on a real linker). Emulation calls
  0x348250 directly.
- **Engine ctx = static .bss global at 0x203d000** (X24 throughout JNI_OnLoad;
  fields used at +0x20, +0x218; doc's "ctx+26624" = +0x6800 is the monitor-callback
  field written by init 0x340DA8 via the `str x28,[x1,#0x6800]` block at 0x342834 —
  that block's x1 is the ctx, it only arrives 0 in emulation because the
  in-binary ELF-symtab hook resolution (`sub_5BEE20`/`sub_5BEF84`, parsing an ELF
  image at hookobj+104) fails without a real linker; faking resolution + forcing
  x1=ctx lets init 0x340DA8 run to its final flattened tail, where a merged
  epilogue RETs to a corrupted LR).
- With X24=ctx, x8/x19=out-string scratch supplied at 0x348250, and
  `__stack_chk_fail` taught to unwind one frame (merged-epilogue false positives),
  JNI_OnLoad progresses through the asset-path builder (`sub_340180`, decrypting
  blob 0x160720) and dies in libc++ locale/iostream init
  (`dl_iterate_phdr`/`pthread_rwlock`/`__errno` sequence at 0x52c37c→0x590b6c).
  ROOT CAUSE of that wall (2026-10-05, session 2): NOT missing
  `libc++_shared.so` — libncgp links libc++ statically and the faulting chain was
  internal. The actual killer was stub-semantics bugs, fixed in
  `ncgp_emulate_strings.LibcStubs`: (1) `__errno`/`gmtime`/`localtime` were
  aliased to malloc(X0) and tried to allocate a buffer of size=X0-arg (garbage)
  — now stable buffers; (2) `__cxa_guard_acquire` always claimed the guard →
  double-init → `std::terminate` — now real 0/1/2 state machine; (3)
  `std::random_device` threw `system_error("random_device failed to open
  /dev/urandom")` because the `open` stub always failed — `open`/`read` now
  serve a fake /dev/urandom fd. `libc++_shared.so` (NDK r29, copied to
  `scripts/rootfs/`) loads fine under Chomper but is NOT required and must NOT
  be loaded while debugging exception paths (two libc++ copies mix exception
  ABIs). Session 3 added a synthetic linker (`dl_iterate_phdr` with nested
  callbacks over the loaded-module registry, `dladdr`, and `dlsym(NULL,·)`
  against a 9142-entry .dynsym table) — functional, but the hook-install ELF
  parser (`sub_5BEE20`) never consumes dl_iterate_phdr, and standalone calls to
  the state builders (`sub_31005C`/`sub_33720C`/`sub_341D08`) fail immediately
  because they are hidden flattened blocks fed by caller register state
  (`sub_31005C` dereferences X20 at its second instruction;
  `sub_33720C` stores via caller-set X1+0x1800). After the fixes JNI_OnLoad executes `sub_340180` to completion and
  continues into its flattened body (0x348264 → dispatch-table region
  0x182f000) where it currently dies on register-state decay: skipped-prologue
  epilogues pop X29/X30 (and callee-saved X21-X24) from stack slots that were
  never stored; seeding `[SP+0x40..0x78]` at entry lets sub_340180's epilogue
  return into the real continuation (0x348264), but deeper chunks rebuild LR/X30
  from ctx/dispatch-table state (X30 = ADRP 0x182f000 + index, index from
  uninitialized ctx) and decay again. Reaching RegisterNatives requires the
  REAL ctx field values (only produced by a fully-successful init 0x340DA8 /
  0x31C524 on a real linker) — partial seeding is whack-a-mole.
- The `RegisterNatives` hook and the payload-cryptor hook remain in place: once
  JNI_OnLoad (or the native Init, if recovered another way) executes the payload
  path, `{blob name, master key (state+4), name-folded key', IV}` is logged and
  offline decryption of all four .dat files is trivial (recipe in §5).

## 6. Obfuscator infrastructure

- **Stub/dispatch tables** at file start (0x1B80–0x23200+): 24-byte entries,
  qword0 = `(target & 0xFFFFFFFF) | (0x12 << 32)`, rest zero. Targets are thunks in
  0xB000–0x43A2C (the dense `sub_28xxxx–0x29xxxx` dispatcher area, 250–330 xrefs each).
  `JNI_OnLoad` is referenced from slot 0x329D8, `FindLibrary` from 0x231F8 — these
  tables are how flattened code reaches entry points (indirect-branch targets).
- NCGP code (0x2E0000–0x36xxxx) is **control-flow-flattened**: IDA reports
  "positive sp value"/"bad sp value", JUMPOUTs into neighbouring "functions"; calls
  become BLR through the stub tables. Treat any pseudocode there as approximate;
  constants/register data flow verified at instruction level.
- `.init_array` (0x645520): 0x340DA8 (NCGP, unnamed), 0x58F44C/0x58F790 (OpenSSL),
  0x28D86C (string lib), 0x2AD750, 0x2AED44, 0x2AEEE4, 0x2B6F84, 0x31C524,
  0x31FE90, 0x3252B4 (NCGP initializers).

## 7. Hooking of library loading

- **Hook object**: `sub_5BAE14(a1)` allocates a 0xF8-byte object (nothrow) and
  initializes it with `sub_5BBFE4`, which zeroes it and stores **`&dlopen` at
  object+224** (0x5bc010) — i.e. slot +224 = original `dlopen`, the adjacent slots
  hold the hook trampoline/state. Allocated from `sub_31CB54`, `sub_33EE80`,
  `sub_33F354` (0x33f62c/0x33f674/0x33f6bc), `sub_33FC98` (0x33fd64/0x33fdac),
  `sub_341D08`.
- **Hook driver**: `sub_5BA1CC` (0x5BA1CC, 0x740) → `sub_5BE204` (0x5BE204, 0x5D8,
  mutex-protected builder of a `std::vector` of **64-byte hook records**
  {name(24B std::string), ptr@+24.., +40, +56 flags}) → resolution via
  `sub_5BAEF4`/`sub_5BAFF4` (dlsym by *decrypted* name, single-call wrappers around
  `dlsym(NULL, name)` with encrypted 16-byte name blobs at 0x160A60 / 0x15FF30).
- Runtime-resolved names present in rodata: `android_dlopen_ext` (0x7BB11), `dlopen`
  (0x7D13F). Direct GOT usage of `dlopen` only from `sub_5BBFE4` (the &dlopen slot).
- **dex side**: no ART-internal symbols; the packer uses pure JNI reflection
  (§2 table) — `ClassLoader.getResourceAsStream` interception is on the Java side
  (NCGPDexLoader), with `FindLibrary` (0x349600) feeding the resolved path back into
  a Java object field (+7680). In-memory ELF execution uses imported `mmap`/`mprotect`.

## 8. Anti-debug / anti-hook / RASP inside libncgp.so

| check / behavior | location | detail |
|---|---|---|
| Thread self-renaming | **`sub_599338`** (0x570), prctl call at 0x5996b0 | decrypts 4 candidate names (blobs 0x15FBD0, 0x15F880, 0x15F890, 0x1609A0), picks one with RNG `sub_319754`, `prctl(PR_SET_NAME=15, name)` — masquerades worker thread name |
| ptrace (indirect) | import `syscall` 0x43DD910 | no `ptrace` import; would be `syscall(__NR_ptrace)` — call sites hidden in flattened code |
| /proc scanning | strings `/proc/self/maps` 0x16815B, `/proc/self/cmdline` 0x178761, `/proc/%d` 0x17FB5C | no plain xrefs (obfuscated addressing); imported `open`/`read`/`fdopendir`/`readdir` support scanning |
| self base / integrity | `sub_5BBB88` (dladdr user), `dladdr` import 0x43DD808 | resolves own load base (GOT/PLT self-checks) |
| monitor threads | `sub_302360` (dladdr + `pthread_create`), `sub_3022FC` (bootstrap, stores cb at ctx+26624), `sub_339710`/`sub_3398A4`, `sub_33F720`, `sub_2F0804`, `sub_301D04` | thread spawners across engine |
| file-watch | `inotify_init` import 0x43DD760 | likely watches `/proc/<pid>/maps` or lib dir |
| env/props | `getenv` 0x43DDA10, `__system_property_get` 0x43DD6E0 | emulator/root property probes (ro.debuggable, etc.) |
| hardening | `getauxval` 0x43DDA20 (AT_SECURE/auxv), `prctl` 0x43DD928, `fork`/`execve` 0x43DD850/0x43DD858 | |
| net | `socket`/`connect` 0x43DD9B0/B8 | present (NCSoft telemetry/auth channel) |
| crypto-layer anti-tamper | `sub_2FEE88` tail: `if (qword_1F15028 != v24) JUMPOUT` | compares runtime-computed value against embedded qword 0x1F15028 (decrypt-time integrity check) |
| string-layer | every internal string decrypted on use (§4) | prevents static IoC extraction |

## 9. Open items (next steps)

1. ~~**String plaintext recovery**~~ — **SOLVED (see §4 key correction).** Recipe:
   key = `file[0x15FF20:+16] + file[0x1601D0:+16]`, KDF `sub_596328`(len 32),
   CBC-decrypt `sub_5978D4` with IV `file[0x160860:+16]`. 295 strings recovered to
   `artifacts/ncgp_strings.txt`. Emulation evidence that NO runtime remap exists:
   Chomper run of the full `.init_array` (`scripts/ncgp_emulate_strings.py`)
   watched the entire 0x15F000–0x1E6C06 region — zero writes; the cipher primitives
   have no global data references; native and Unicorn execution agree with the
   static recipe once the key layout is corrected.
2. **Payload keys**: hook `sub_5C0D80` (0x5C0D80) → dumps per-blob {name, key', IV}
   → offline decrypt of all four .dat files. Static KPA exhausted (§5).
   Emulation route (§5): JNI_OnLoad's real body executes under Chomper through
   `sub_340180`. Session 3 built a **synthetic linker** (real
   `dl_iterate_phdr`/`dladdr`/`dlsym` over the loaded-module registry) — it
   works, but `sub_5BEE20` does not consume dl_iterate_phdr, and standalone
   calls to the state builders fail on hidden-entry register chains. The
   loader's init is one flattened flow whose state only materializes under a
   real ART/linker environment; static/emulation routes are exhausted.
   REMAINING ROUTE: device/emulator Frida pass hooking `sub_5C0D80` (0x5C0D80)
   — one hook dumps {name, master key (state+4), IV} for all payloads; the
   offline decrypt recipe (§5: CFB `sub_597D4C` + name-folded KDF key) is ready
   in `scripts/ncgp_string_decrypt.py`.
   **Session 4 (final static push) — BOTH lanes failed, verdict is definitive:**
   - *Lane A (ctx watch)*: an unconditional Unicorn write-hook on the whole
     engine ctx [0x203D000, +0x400) across the entire best-effort init +
     JNI_OnLoad emulation logged **zero writes** — the master key never
     materializes in emulated memory; no mid-flight harvest is possible.
   - *Lane B (exhaustive KPA)*: `scripts/ncgp_kp_sweep.c` (native, reuses the
     binary's own KDF/CBC/CFB; §4 self-test `java.lang.Object` verified) swept
     **1,459,485 candidate 32-byte keys** through **~3.4 billion decryption
     tests** (24 name folds incl. "","" variants × KDF len 16/24/32 × 19 IVs
     [K[sel:sel+16] sel 0..16 + IV@0x160860 + zero] × CFB `sub_597D4C` + CBC
     `sub_5978D4` cross-check × 4 payload targets with strict dex/ELF/ZIP
     header validation): §4-decrypted and raw 16-aligned AND 1-byte-slid
     windows of **all of ncgp.dat, ncgw.dat, ncge.dat, ncgn.dat, libncgm_.so,
     and libncgp .rodata 0x15F000–0x1E6C06** — **no valid magic anywhere**.
     The ~10 weak 4-byte "ncgp"/"PK" hits were all verified as 2⁻³²
     coincidences (no header structure beyond the magic bytes).
   - Notable tooling finding: macOS resets TPIDR_EL0 under user code/mmaps, so
     the native harness's segv handler whitelists the six crypto functions'
     canary-load PCs (any other fault aborts loudly — a catch-all zeroing
     produced phantom magic hits earlier; the whitelist eliminated them).
   CONCLUSION: the payload master key is not present in any static material of
   this sample — it is provisioned at runtime through paths that require a real
   device/linker. **Device Frida on `sub_5C0D80` is the only remaining route.**
3. `RegisterNatives` block for `NCGP.Init/Load` (inside flattened JNI_OnLoad) —
   recoverable via the RegisterNatives hook in `ncgp_emulate_payloads.py`, or by
   fixing up the `sub_58FCCC` input (likely a jobject field the JNI mock must
   materialize as a real address).
4. Exact dlopen-hook trampoline install (which bytes get patched; whether GOT of
   libUnreal stub or inline hook) — in `sub_5BA1CC`/`sub_5BE204` records.
5. `ncgp.dat`/`ncgw.dat` parsing once keys from (2) are known. Note the string
   table also references a 5th asset **`ncgu.dat`** (0x15f780 blob) not shipped in
   `assets/ncgp/` — likely a server-pushed update blob.

## 10. Asset → decrypt → load mapping (current understanding)

| asset | size | presumed plaintext | loader path |
|---|---|---|---|
| `assets/ncgp/ncge.dat` | 2.1 MB | packed real classes.dex | Java: AssetManager.getResourceAsStream (helper sub_2A9F0C) → native buffer → state object → `sub_5C07E0`/`sub_5C0D80` (NCGP-CBC) → `InMemoryDexClassLoader`-equivalent via reflection (sub_2B8CCC newInstance helpers) |
| `assets/ncgp/ncgn.dat` | 4.3 MB | packed libncgm_.so (NCGuard) | same pipeline → anonymous mmap + in-memory ELF load → hook object makes it visible to later dlopen calls |
| `assets/ncgp/ncgp.dat` | 7.3 KB | params (keys/config) | decrypted first; feeds state object (+0/+4 fields) |
| `assets/ncgp/ncgw.dat` | 1.3 KB | index/whitelist | `sub_5C09C8`-style hash map source |
| `libUnreal_.so` (76 MB) | — | encrypted UE4 game binary | handled by stub libUnreal.so (analyzed separately in instance s7w7); libncgp provides the dlopen/android_dlopen_ext hook layer (§7) |
