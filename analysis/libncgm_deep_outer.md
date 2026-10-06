# libncgm.so (NCGuard in-game module) — deep analysis

Binary: `unpacked/libncgm.dec.so` — 10,355,080 bytes, ARM64 ELF, stripped, SONAME `libncgm.so`
Companion: `analysis/libncgm_dec.c` (6109 functions), `analysis/libncgm_meta.txt`
Java side: `jadx_dex/dex_1/sources/com/ncsoft/ncgm/`, consumer in `jadx_dex/dex_23/.../GameActivity.java`
Build marker: `.ncgmver` = **`2026.09.02.7d5b59af`** (plaintext)

---

## 0. Critical finding — read this first

**`libncgm.dec.so` is not functionally decrypted.** Only the outer NCPacker container
(`assets/ncgp/ncgn.dat`) layer was removed. The module keeps a second, inner encryption
layer that covers essentially the whole module:

| region | vaddr == file off | size | state |
|---|---|---|---|
| ELF metadata, dynsym, dynstr, `.rela.dyn`, `.rela.plt`, `.gcc_except_table`, `.eh_frame*` | 0x0 – 0x34727C | ~3.4 MB | **plaintext** |
| zero pages | 0x1B1000 – 0x262000 | 952 KB | zeros |
| **code + rodata (NCGuard + static OpenSSL 3.x + zstd/LZ4)** | 0x34727C – 0x84598C | **~5.0 MB** | **encrypted (H ≈ 8.00/8)** |
| `__lcxx_override` + PLT thunk table | 0x84598C – 0x85A4E0 | 82 KB | **plaintext** (only real code) |
| `.data.rel.ro`, `.dynamic`, `.got.plt` | 0x85E4E0 – 0x8E6000 | | mostly zeros (filled by loader) |
| `.ncgmver` + tail | 0x8E9AA8 – 0x8FBAE0 | | plaintext (mostly zeros + version) |
| **private data (string/policy tables)** | 0x8FC000 – 0x9734E8 | **475 KB** | **encrypted (H ≈ 8.00)** |

Evidence (all reproducible with the snippets used during analysis):

- Shannon entropy is exactly 8.00 bits/byte across every 64 KB window of
  0x345860–0x845860; zero runs, zero 16-byte-block repeats at any alignment
  (not ECB — consistent with the custom 128-bit CBC that `docs/ncpacker-loader.md`
  documents for the NCGP family), no zstd magic.
- Bytes at the dynsym-declared `JNI_OnLoad` (0x39E024, size 0x184) are random
  ciphertext, not ARM64: `db7f fee3 9568 593e ae8f 68d5 54fc de1c …`
- `INIT_ARRAY` (DT 0x19 → 0x8D9FA0) and `FINI_ARRAY` are **zeroed on disk**.
  The module cannot self-initialize; decryption, relocation and init are done
  externally by **libncgp.so**, which maps it (see `docs/ncpacker-loader.md` §10:
  `ncgn.dat` = packed `libncgm_.so`, "anonymous mmap + in-memory ELF load").

Consequences for the other artifacts:

- **`libncgm_dec.c` is unusable noise for the NCGuard code.** Its 6109 banners are:
  33 `__udf(0)` stubs on the zero pages; ~636 garbage "functions" (4–28 bytes) produced
  by running Hex-Rays on ciphertext (e.g. `ASN1_INTEGER_set_int64 @ 0x5BC248` =
  `_WriteStatusReg(...); JUMPOUT(0xFFFFFFFFFC206C54)` — ciphertext decoded as
  instructions); the 5283-entry PLT thunk table decompiled into 5178 tiny functions;
  and exactly two real functions, the `operator new` overrides (below). Real OpenSSL
  functions such as `ZSTD_compressBlock_fast` (0x4A35FC, 0x4818 bytes) and
  `SSL_CTX_new_ex` (0x54C8A4) have **no banner at all** — coverage is partial junk.
  The claim "0 decompile fails" is technically true and practically meaningless.
- **`libncgm_meta.txt` "exports" are not addresses of code.** Each line is the
  (file offset of the name string inside `.dynstr`, name) pair — e.g. `0x6c79e JNI_OnLoad`
  is the string "JNI_OnLoad" at 0x6C79E, while the real export lives at 0x39E024
  (dynsym entry 0x12F8-based). Treat meta as a strings table only.
- **`.ncgmver` is *not* encrypted** (contrary to the task premise). It is cleartext
  `2026.09.02.7d5b59af\0` at file 0x8E7648 (VA 0x8EF648, LOAD#3). It is the only
  readable version marker; the sibling `libncgp.so` build is `2026.07.23.db444dff`.

To get analyzable NCGuard code you must either (a) dump the module from a live process
**after** NCGuard init (post-decryption memory snapshot), or (b) drive the libncgp
loader under emulation (the repo already has the harness pattern in
`scripts/ncgp_native_harness.c` / `ncgp_emulate_*.py`) and snapshot the mapped,
decrypted image. Everything below is what *is* recoverable statically.

---

## 1. Real ELF facts (parsed from the file; section headers are gutted by the packer)

Program headers (10): one R+E LOAD 0x0–0x85A4E0; three RW LOADs; GNU_RELRO covers
0x85E4E0–0x8E6000; `FLAGS = BIND_NOW`, `FLAGS_1 = NOW`.
Dynamic: NEEDED = libz, libm, libdl, libc; SONAME = libncgm.so;
SYMTAB 0x12F8, STRTAB 0x62344 (342,287 B), GNU_HASH 0x4C1F0, RELA 0xB5C58 (33,137 relocs),
JMPREL 0x176930 (5,282 entries), PLTGOT 0x8DB580.

Defined dynamic symbols: 9,888 FUNC (the full static OpenSSL 3.x + zstd/LZ4 set, all
pointing into the encrypted region) plus exactly two defined NCGuard exports:

| export | addr | size |
|---|---|---|
| `JNI_OnLoad` | **0x39E024** | 0x184 |
| `JNI_OnUnload` | **0x39E1A8** | 0xB0 |

### 1.1 The only plaintext code: PLT thunks and operator-new overrides

0x845AA0–0x85A4E0 is a 5,283-entry PLT replacement (last thunk at 0x85A4D0; one entry
per `.rela.plt` JUMP_SLOT, BIND_NOW-resolved). Each 16-byte thunk is:

```asm
adrp x16, page            ; PC-relative to .got.plt
ldr  x17, [x16, #off]     ; GOT slot
add  x16, x16, #off       ; x16 = &GOT slot (lazy-resolver convention)
br   x17
```

Slot 0x8DB590 (thunk at 0x845AA0) has **no relocation** and its file value is the thunk's
own address — the classic PLT[0]/resolver slot; `INIT_ARRAY` pointing at 0x845AA0 would
self-loop, but it is zeroed anyway (§0). The `__lcxx_override` section (0x84598C–0x845A98)
holds LLVM LTO `operator new` overrides that call into the encrypted region
(`sub_846300`, `sub_85A3C0`, `sub_845D20`, `sub_845D40`, `qword_8DB158/160`) — i.e.
even the global allocator is routed through decrypted-at-runtime code.

### 1.2 Import surface (216 undefined symbols — real capabilities of the decrypted code)

Present (RASP-relevant): `syscall`, `prctl`, `kill`, `sigaction`, `inotify_init/add_watch/rm_watch`,
`dl_iterate_phdr`, `dladdr`, `dlopen`, `dlsym`, `__system_property_get`, `getauxval`,
`getifaddrs`, `socketpair`, `sendto`/`recvfrom`, `getsockopt`/`setsockopt`, `getpeername`,
`getsockname`, `select`, `pipe`, `pthread_*` (full set), `clock_gettime`, `gettimeofday`,
`mmap`/`mprotect`/`madvise`, `__register_atfork`, `__stack_chk_fail`, `gettid`/`getpid`,
`geteuid`, `uname`, `fstat`, `fcntl`, `__open_2`, `__read_chk`, `inflate*` (libz).
**Absent:** `ptrace` (would go through `syscall`), `fork`, `execve`, `popen`, `socket`,
`connect`. Note: no direct `fopen`/`open` — file access via `__open_2`/`fdopen`/`fdopendir`.

---

## 2. JNI surface (Java-side contract; native bodies encrypted)

No `Java_com_*` exports exist → **all** `com.ncsoft.ncgm.NmClient` natives are bound via
`RegisterNatives` inside the encrypted `JNI_OnLoad` (0x39E024). The complete bridge list
(from `jadx_dex/dex_1/.../com/ncsoft/ncgm/NmClient.java`):

| Java method | native? | role |
|---|---|---|
| `NmClient.<clinit>` | — | `System.loadLibrary(NCGP.LoadS("c0a29e61…"))` — lib name itself is decrypted by NCGP at runtime ("ncgm") |
| `SetInstance(NmClient)` | ✔ | hands the Java singleton to native |
| `SetJavaPolicyItem(NmJavaPolicyItem, MacroSpec, pattern_condition)` | ✔ | passes the macro-engine singletons (reflection targets, see §4) |
| `SetContext(Context)` / `Initialize(String)` | ✔ | init pair called by `s0.a()` |
| `OnCreate/OnStart/OnResume/OnPause/OnStop/OnDestroy(Activity)` | ✔ | lifecycle (fed by `r0` HandlerThread with 1 s debounce, `r0.a`) |
| `OnEvent(String,String)` | ✔ | named event channel |
| `PutData(int,String,String,String)` | ✔ | generic KV (id 4 = activity class record at init) |
| `PutHouseData(String)` | ✔ | game-telemetry JSON channel (from `h.i4/i6/i8`) |
| `GameInteraction(byte[],int)` | ✔ | in-band game ⇄ guard messages |
| `ReceiveHandler(byte[],int)` | ✔ | in-band receive |
| `SetSendHandler(long)` / `SetPluginPolicyHandler(long)` | ✔ | registers **raw longs** = native function pointers into the UE4 side |
| `GetLongData(int)` / `GetStringData(int)` | ✔ | native value fetch (ID spaces below) |
| `GetDeviceData(int)` | **Java** | policy IDs 0x4000001–5, see §4 |
| `CStr(int)`, `OStr(int,int)` | ✔ | string-table ops (likely the string-decrypt choke point on the native side) |
| `NotifyEvent(int)` (private, via `notifyEvent`) | ✔ | native event injection |

ID spaces observed:

| space | IDs seen | consumer |
|---|---|---|
| requests (`INCGuard.requestData/String`) | 65537=0x10001, 65538=0x10002 | `s0`: `requestData(65537)→GetLongData(0x3000001)`, `requestData(65538)→GetLongData(0x3000002)`, `requestString(65538)→GetStringData(0x2000002)` |
| native strings | 0x2000002 (emulator type, → UE4), 0x2000003 | reports (`y0.a`, `x0.a`) |
| native longs | 0x3000001 (is-emulator flag; `if (1==GetLongData(50331649))` include emulator string), 0x3000002 | `s0`, `m0.b`, `y0.a` |
| device data | 0x4000001–0x4000005 | `NmClient.GetDeviceData` (Java) |
| events | 0x1000001 force-report, 0x1000002 data-change, 0x1000008 watch-list drained | `o0.run`, `w0.a` |

Entry chain: `InitiatorEx(activity, [sdkKey])` → `s0.f.a(activity, str)` → permission
check via two `NCGP.LoadS` permission names, `Thread.setDefaultUncaughtExceptionHandler(new l())`
→ `y0.k.a(app, str)` → `NmClient.SetContext` → `NmClient.Initialize(str)` →
`r0` lifecycle thread + `registerActivityLifecycleCallbacks(p0)` →
`NmClient.PutData(4, …, activity.getClass().getName())`. UE4 obtains the interface via
reflection `InitiatorEx.getNCGuardInterface()` (`GameActivity.AndroidThunkJava_GetEmulatorType`,
dex_23:4153) → `INCGuard.requestString(65538)`.

---

## 3. String encryption — what is and isn't recoverable

- **`.ncgmver` is plaintext** (`2026.09.02.7d5b59af`); there is nothing to decode there.
- The 5 MB code region and the 475 KB private data region (0x8FC000, where the native
  string table, policy blobs and report templates must live) are encrypted with the
  family's custom 128-bit cipher. **Key material is not present in plaintext anywhere in
  this file** (checked all four LOADs; LOAD3 holds only OpenSSL date formats and the
  version string). Per `docs/ncpacker-loader.md` §4 the NCGP cipher is
  KDF(`sub_596328`, perm `[5,14,7,11,4,0,6,2,13,9,10,3,12,8,1,15]` + mask table) →
  schedule → custom CBC (`sub_5978D4`), with per-module key/IV in that module's rodata —
  i.e. inside libncgm's *own encrypted* rodata here, or supplied by libncgp at map time
  (the `ncgp.dat` params blob "feeds state object"). It cannot be bootstrapped from this
  artifact alone.
- **Java-side strings** are `NCGP.LoadS("<32 hex>")` tokens, decrypted by the packer
  (AES per the loader docs). ~700 tokens in the ncgm package; they cover permission
  names, JSON keys, thread names, URLs' paths. Recovering them needs the NCGP string key
  applied at runtime (Frida hook on `NCGP.LoadS`), not static analysis.
- **Janus** (XOR+ROT13, `scripts/janus_decode.py`) is used by the `libUnreal.so`
  trampoline, **not** by libncgm.
- What *is* recovered: the **libncgp decrypted string table**
  (`artifacts/ncgp_strings.txt`, 295 strings) names the whole NCGuard machinery —
  see §5. The tokens `USE_NCGM`, `#Strings`, `libncgm.so.plt`, `OnEvent`, `ncgu.dat`
  (a 5th asset referenced but not shipped — likely server-pushed) tie the packer's
  watcher directly to this module.

---

## 4. Policy engine (task 4) — mostly Java-implemented, native is the enforcer

**`NmClient.GetDeviceData(0x4000001..5)`** (pure Java):
- 0x4000001: `c.a(ctx).getJSONObject(0)` — element 0 of the shipped policy/config JSON
  (`c.a` reads the raw resource id'd by `NCGP.LoadS("2ab48479…")` "raw/…").
- 0x4000002: `y0.k.a()` — full report JSON (§6).
- 0x4000003: `y0.k.b()` — policy JSON: `{native-policy a1.a(false), gamedata, GetStringData(0x2000003), package, process}`.
- 0x4000004: `m.a(1)` — consume-and-clear the **exception report buffer**.
- 0x4000005: `m.a(2)` — consume-and-clear the **crash report buffer**.

**Macro engine** (`NmJavaPolicyItem`): a server-pushed JSON→reflection object graph
(base class `b.SetIntMemberValue/SetStringMemberValue` writes declared fields by name —
the same instances are handed to native via `SetJavaPolicyItem`, so native code pokes
these fields through cached `jfieldID`s). Structure: `subject/id/key/loginTriggers/
macroList[]`; each `MacroSpec` has `tag, enable_condition, repeat_interval,
o_max, r_max, p_max, t_max, s_max, quick, ex, delay, conditionList[]`; each
`pattern_condition` has `name, detect_action, condition_object[], condition_count[]`.

Runtime (`m0`): `NmClient.changedStatus(status)` selects the active macro via
`m0.a(ctx)` — it string-matches `enable_condition` against a device string
`E = "<w><sep><h><sep><dpi>[-emu]"` (built from the config JSON + `GetLongData(0x3000001)`
emulator flag). Each active `m0` spawns **4 worker threads** (`j0,i0,k0,l0`) consuming
linked-list queues fed by the game through `IGameData.i4/i6/i8(int…)` and `q4`
(→ `NmClient.PutHouseData(JSON)` + queued to `m0.h`/`m0.c`), against the `*_max` budgets
and `repeat_interval`/`delay`. `NmJavaPolicyItem.setLoginTrigger()` re-arms triggers
through `a1`/`z0`. Detection actions presumably map to `detect_action` + `toastMessage(1..4)`
→ locale-selected `y0.j` strings incl. **"Action Required!\nSecurity Policy Violation Detected"**.

---

## 5. Detection catalog

### 5.1 Native (libncgm) — bodies encrypted; capability inferred from imports + packer strings

Direct evidence inside libncgm is not statically available (§0). What can be stated:

- **Anti-debug**: `Debug.isDebuggerConnected()` used twice on the Java side
  (`m.a(Exception)` — prints stack only under debugger, otherwise silently buffers to the
  report; `n0.a(boolean)` — records a debugger flag into the device JSON). Native has
  `syscall` + `prctl` + `kill` imports for ptrace/TracerPid-style work.
- **Packer-side watcher strings** (`artifacts/ncgp_strings.txt` — libncgp, which hosts
  the watcher that guards the mapped libncgm) give the mechanism vocabulary:
  - `watcher.tracer` + `TracerPid` + `/fd/…` + `libncgm.so.plt` — tracer check aimed at
    the guard module itself;
  - `watcher.hooking` + `misc.config` — hook detection;
  - `watchdog.env` + `/proc//status` — **rooting** watchdog;
  - `pattern.watcher` + `textcompare` + `/maps` + `/proc/%d/maps` + `/proc/%d/task` +
    `pattern.file/app/sensor/regex/search/group_all` + `/data/data` — **maps/task scan
    with regex patterns** (frida/xposed/loader names would be pattern-table content,
    shipped encrypted in `ncgw.dat`/`ncgu.dat`);
  - `engine.vm` + `libhoudini.so` — **emulator / x86-translation** detection;
  - `adb_enabled` (via `__system_property_get`), `instant_suicide`, `suicidewhitelist`,
    `killProcess`, `myPid`;
  - integrity: `SIGN_INTEGRITY`, `CSV_DATASINTEGRITY`, `UNITY_ANTI_DUMP`, `PACKTIME`;
  - `RenderThread` thread-name check; `getDexPath`, `pathList`, `dexElements`,
    `newInstanceNeeded` — ClassLoader/dex-tamper surface.
- No `ptrace`/`connect`/`socket` imports in libncgm itself; port-scan-style frida checks
  were **not** observed in this module (that was libncgpa per `docs/gpa-client.md`, which
  is emulator-focused and explicitly has *no* root/frida native checks — the frida/root
  burden is split between the Java ncgm package and the packer watcher).

### 5.2 Java-side collectors (`com.ncsoft.ncgm`)

| check | where | mechanism |
|---|---|---|
| debugger | `m.a`, `n0.a` | `Debug.isDebuggerConnected()` → report flag / print gating |
| exception capture | `m.a(Exception)`, `l.uncaughtException` | buffers to `m.c`/`m.d`, keyed by stack-hash, with cause + thread stacks |
| device fingerprint | `n0.a(boolean)` | pid, `os.name`, Build.PRODUCT/FINGERPRINT/ID/MODEL/TYPE/DEVICE/MANUFACTURER/BRAND/HOST/TAGS/HARDWARE, SDK, ABIs, **app signature MD5/SHA hash** (`n0.b`), **ANDROID_ID hash** (`n0.a`), locale, timezone, screen metrics from config JSON, debuggable flag (`flags&2`), debugger flag |
| emulator | native `GetLongData(0x3000001)`, `GetStringData(0x2000002)`; sensor list `d1.a()` (name/vendor/version/type/range/resolution/power/minDelay for every sensor — cheap emulator tell) | native + Java |
| policy/config tamper | `y0.a(ctx,str)` reads raw resource, `a1` dir checks (`getDir(...).endsWith(...)`) | Java |

### 5.3 Speedhack / time

No direct evidence in the available plaintext (native bodies encrypted). Imports
`clock_gettime`, `gettimeofday`, `difftime`, `mktime` exist. The GPA telemetry SDK
(`docs/gpa-client.md`) is the one with the metrics watchdog; no speedhack-specific
strings were recovered.

---

## 6. Reporting / response (task 5)

- **Report assembly**: `y0.a()` / `x0.a(JSONObject)` build the full report: merged
  device JSON (`n0`) + game data (`h.a`) + policy (`y0.c`) + `GetStringData(0x2000003)`
  + package/process names + random UUID + (if emulator) `GetStringData(0x2000002)` +
  full sensor array (`d1`). `y0.b()` builds the lighter policy payload.
- **Triggers**: `INCGuard.forceReport(str)` → `o0.run`: `gamedata.addData(<key>, str)` +
  `NmClient.notifyEvent(0x1000001)`. Data-watch callback `w0.a` fires
  `notifyEvent(0x1000002)` on value change and `0x1000008` when the watch list drains
  (then re-arms via `a1/z0`). Crash/exception buffers are pulled via GetDeviceData
  0x4000004/5. All NotifyEvent ids route into the encrypted native engine.
- **Transport**: (a) `com.ncsoft.socket.stomp` — the guard speaks STOMP over the game's
  channel (`GameInteraction`/`ReceiveHandler`/`SetSendHandler` in-band with UE4);
  (b) `network.IS3Wrapper` — `uploadData/uploadFile/downloadFile/setKeys` — direct S3
  push (keys native-supplied); (c) the GPA SDK endpoints from `docs/gpa-client.md`
  (`https://sdk.gpa.ncsoft.com`, UDP 61101) for the telemetry sibling. Exact ncgm
  endpoints are `LoadS`-encrypted.
- **Response on detection**: no crash/suicide in the Java layer — the visible UX is
  `NmClient.toastMessage(1..4)` → locale (Korean vs default) variant of the
  `y0.j` strings ending in "Action Required!\nSecurity Policy Violation Detected", plus
  reporting. Hard enforcement (kill/crash) would be native/`instant_suicide` in the
  packer — not observable in this artifact.

---

## 7. Self-protection (task 6)

- Inner encryption of 100% of code + private data (§0); zero repeated blocks → CBC-style.
- Zeroed `.init_array`/`.fini_array` — no in-ELF entry point; the loader (libncgp) is the
  only initializer. Defeats naive static init-array hooks.
- All internal calls forced through the GOT (5,282 JUMP_SLOTs against the module's own
  syms, BIND_NOW) + 5,283 PLT thunks in the clear — indirect-everything, no direct
  BL targets to scan in plaintext.
- Section headers gutted (packer-rewritten shdr: 29 entries, most NULL/invalid link
  fields) — `readelf -S` partially fails by design.
- `operator new`/`operator new(align)` globally overridden (`__lcxx_override`) routing
  allocation through decrypted-runtime code — heap-behavior fingerprinting + control.
- `__stack_chk_fail`, `__register_atfork`, `madvise` imports; `dl_iterate_phdr` for
  self-image discovery. `UNITY_ANTI_DUMP` / `SIGN_INTEGRITY` / `CSV_DATASINTEGRITY`
  markers in the packer strings.
- Control-flow flattening: documented for libncgp (`ncpacker-loader.md` §0); libncgm's
  code is unreadable at rest so obfuscation style can't be confirmed until a live dump.

## 8. libUnreal ↔ libncgm interaction (task 7)

- No plaintext exports of libncgm are consumed by the game binary directly (both are
  mapped in-memory by libncgp; interaction is mediated).
- **Game → guard**: UE4 JNI thunk `GameActivity.AndroidThunkJava_GetEmulatorType()`
  (dex_23:4153) → reflection on `InitiatorEx.getNCGuardInterface` →
  `INCGuard.requestString(65538)` → native `GetStringData(0x2000002)` (emulator type).
  Game telemetry flows via `IGameData.i4/i6/i8/q4` → `PutHouseData` JSON → native macro
  engine. `GameInteraction`/`ReceiveHandler` are the in-band byte channel.
- **Guard → game**: `SetSendHandler(long)` / `SetPluginPolicyHandler(long)` register
  native→UE4 callbacks (raw function pointers handed across JNI); `GetGameDataString()`
  reads back accumulated game data.
- **Init order**: NCGuard init (`InitiatorEx`) happens from the Java side after
  `NCGP.Load()` succeeds (architecture.md boot sequence); the UE4 side fetches the
  interface lazily via reflection the first time `GetEmulatorType` is called.

---

## 9. What to do next (to answer the originally-posed native questions)

1. Live dump: run the game, let NCGuard initialize, then dump the libncgm mapping from
   `/proc/<pid>/maps` — the in-memory image is the decrypted module (mirror how
   `artifacts/ncgp_region_post_init.bin` was produced for libncgp).
2. Or emulate: extend `scripts/ncgp_emulate_payloads.py` to let libncgp map `ncgn.dat`
   and snapshot the result — recovers both the code and the native string/policy tables
   (incl. the 0x8FC000 blob) without a device.
3. Frida-hook `NCGP.LoadS` once to recover all ~700 ncgm Java tokens (permissions, JSON
   keys, endpoints) in one pass.
4. The `.i64` (89 MB) alongside this file cannot substitute for the above — it was
   built from the same ciphertext.

## Appendix — verification commands used

- dynsym/relocs parsed manually from 0x12F8 / 0xB5C58 / 0x176930 (section headers are
  gutted; `arm-none-eabi-readelf --dyn-syms` fails, `--program-headers` works).
- Entropy: per-64KB Shannon over 0x195860–0x85A4E0; per-16KB over LOAD4 0x8FC000.
- ECB test: 16-byte block histogram, aligned and unaligned — 0 duplicates.
- Thunk scan: pattern-match `adrp x16; ldr x17,[x16,#]; add x16,x16,#; br x17` over
  0x845AA0–0x85A4E0 → 5,283 hits == .rela.plt entry count + 1.
- INIT_ARRAY file-offset mapping: LOAD#2 vaddr−file delta 0x4000 → content 0x0.
