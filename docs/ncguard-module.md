# libncgm.so — the definitive NCGuard module map (AION 2 Android, inner-decrypted)

Binary: `unpacked/libncgm.full.so` — 10,355,080 bytes, ARM64 ELF (AARCH64, LE, stripped, SONAME `libncgm.so`)
SHA-256 `f8e5f93592303a2af854c4d83091f037a65f52d35ba0886e415d87d1d3f42ee3`, MD5 `59024331e8a56956896b685aff19ff75`
Context: com.ncsoft.aion2 v1.0.51 (UE4). The packed `libncgm_.so` (4.0 MB ciphertext in `assets/ncgp/ncgn.dat`) is decrypted + decompressed in memory by libncgp; this image is the reconstructed ground truth (live PH1 r-x dump spliced over the disk ELF — see `analysis/ncgm_rebuild.md`).
All addresses below are file offsets == PH1 vaddrs (identity mapping). IDA instance used for verification: `libncgm.full.so` (26,058 functions; code 0x345860–0x84598C).

Supersedes/consolidates the earlier outer/inner-layer working reports (since removed;
intermediate decompiler dumps `libncgm{,_full}_dec.c` are recreatable from the IDA
database on demand). This report re-verifies every load-bearing claim against the live
IDA database and adds: the no-hooks proof, the inotify file-watch subsystem, native ID
dispatch tables, detect_action parser walk, and the iOS cross-reference.

Artifacts produced here: `artifacts/ncgm_strings.txt` (641 clean plaintext strings), `artifacts/ncgm_detections.json`,
`artifacts/ncgm_hooks.json`, `artifacts/ncgm_policy_ids.json`. Full 6,071-record decrypt attempt (incl. failed records)
remains at `analysis/ncgm_pool_all_strings.{txt,json}`.

---

## 1. Identity

- **Build**: `.ncgmver` section (VA 0x8EF648) = plaintext `2026.09.02.7d5b59af` — build date 2026-09-02 + git-ish hash.
  Sibling builds: libncgp `2026.07.23.db444dff`, (iOS iOSWrapper policy `2026011499` — see §8).
- **Compiler**: NDK clang — `.comment`-equivalent strings at file 0x8E766F:
  `Android (9352603, based on r450784d1) clang version 14.0.7` (the NCGuard build, NDK r25-era) plus
  `clang version 19.0.1 / 19.0.0` ×3 (the statically linked OpenSSL 3.x build). libc++ (`NSt6__ndk1`) throughout,
  LLVM LTO `__lcxx_override` (global `operator new` overrides) at 0x84598C.
- **Bundled third-party code** (all in the encrypted region, dynsym-visible): static **OpenSSL 3.x** (QUIC/ossl 3.x
  symbols, ~5.9k of the 9,888 defined FUNC exports), **zstd**, **LZ4/LZ4F**. NEEDED: libz, libm, libdl, libc.
- **Section/segment layout** (reconstructed; packer gutted shdr): 10 PHDRs; one R+E LOAD 0x0–0x85A4E0;
  GNU_RELRO 0x85E4E0–0x8E6000 (BIND_NOW, FLAGS_1=NOW); RW LOADs incl. `.ncgmver` at 0x8EF648 and the
  **PH4 private-data segment 0x8FC000–0x9734E8 (475 KB, still ciphertext at rest — see §7)**.
  Entropy: code region on disk H≈8.00 (inner-encrypted); after reconstruction H=6.77 (code), 7.07 (rodata).
- **Exports**: 9,888 FUNC dynsym (OpenSSL/zstd/LZ4) + exactly two NCGuard exports: `JNI_OnLoad` @ **0x39E024**,
  `JNI_OnUnload` @ **0x39E1A8**. No `Java_com_*` exports — the entire Java surface is `RegisterNatives`-bound.
- C++ lambda/symbol obfuscation: hash-mangled names inline (e.g. `…KillProcessE14NmDetectActionE3$_3` @ 0x40AD08).

## 2. Initialization

### 2.1 JNI_OnLoad @ 0x39E024 — dual personality (verified by decompile)

- `qword_8F1270 = vm` always.
- **Loader handshake**: `if (reserved && *(u64*)reserved == 0xC500C00E)` → once-init core (`sub_376B60` on
  `qword_8F0418`) then `*(u64*)reserved = sub_376A50(...)` — writes the **7-function bridge table at 0x8F03D8**
  through `*(reserved+8)` and returns it to libncgp:
  `0x8F03D8 sub_376538` (core init + status byte), `0x8F03E0 sub_376388` (policy apply + `(0x140000|flag)` callback),
  `0x8F03E8 sub_376660` (string-keyed map insert), `0x8F03F0 sub_376930`, `0x8F03F8 sub_3769C0`,
  `0x8F0400 sub_376264` (worker-thread factory), `0x8F0408 sub_37682C` (manager lazy-inits).
- **Normal path** (`System.loadLibrary`): GetEnv/AttachCurrentThread → `sub_3760B0(vm)` (once-guard `byte_8F0508`)
  → `sub_39ED5C(vm, env)` which performs the `RegisterNatives` for `com/ncsoft/ncgm/NmClient` (single site,
  `JNIEnv+1720`; static table **0x8F1330**, 20 methods — table in §5).
- Every function uses a TPIDR_EL0+40 stack canary; mismatch → `sub_845B80` failure path that re-enters the caller
  (`JNI_OnUnload` tail) — an anti-tamper tripwire, not normal stack checking.

### 2.2 What init installs — and the hook question (verified)

**libncgm installs NO libc/ART hooks.** Proof from the live database:
- libc `mprotect` PLT (0x855280) has xrefs **only** from `CRYPTO_secure_malloc_init` (OpenSSL). No code anywhere does
  mprotect(RX→RW)+patch+mprotect(RX); no GOT-slot writer exists outside the loader-populated relro.
- `dlsym` (PLT 0x846FE0) is called only from module-enumeration helpers `0x83B88C`/`0x83B98C`/`0x844D0C` — used to
  resolve modules for *scanning*, not for interposition.
- `watcher.hooking` @ 0x3E1644 is **read-only**: it diffs module code regions against stored snapshots
  (`sub_83A8D4`) and reports; it never writes.
- Rationale is architectural: all security I/O uses **raw syscalls** (inline SVC: openat, read, close, lseek,
  fstatat, getpid/getppid/gettid, kill, ptrace, mprotect, mmap, clone, wait4, pipe2, socket/sendto/recvfrom/
  setsockopt/connect, getrandom, prctl, rt_sigaction, exit_group, faccessat, mkdirat, …), so libc-level
  `Interceptor.attach` hooks see almost nothing.

What init *does* install:

| install | address | detail |
|---|---|---|
| signal tripwire | 0x435B1C | raw rt_sigaction for SIGILL(4), SIGTRAP(5), SIGABRT(6), SIGBUS(7), SIGSEGV(11), SIGCHLD(17) → 0x435C34 → 0x43531C (resolves `android/os/Process.myPid()I` + `killProcess(I)V` via cached JNI refs — kills via Java land) |
| inotify file watch | 0x3DFBE8 / 0x3E0398 (thread 0x3DFE2C) | `inotify_init` lazily in `sub_3E0398`; per-key `inotify_add_watch`; registration sweep `sub_3D0AB0` (dir listing + watch); globals `dword_8F32A0`/`qword_8F3408` (name seed "FIr…") — file-integrity watching |
| ptrace self-defense/counter-attack | 0x3F0D14 | PTRACE_SEIZE+PTRACE_INTERRUPT per target pid; detach-all walker 0x3EFE08 |
| worker threads | PLT 0x845C70 (36 pthread_create sites) | factory 0x376264; "Watchdog" (0x420514), "Okio Watchdog" decoy name (0x81E168, prctl 0x81E408) |
| JNI natives | table 0x8F1330 via 0x39ED5C | 20 methods (§5) |
| loader bridge | 0x376A50 | 7 fn ptrs at 0x8F03D8 (above) |
| /proc fd caching | 0x3ECBCC | opens /proc/self/{cmdline,status,task} once, keeps fds (+384/388/392) |

## 3. Detection catalog (every check, address-verified)

Naming convention: **watcher.*** = periodic policy-gated watchers (registered with hubs `sub_425CC0`/`sub_426864`);
**scanner.*** = on-demand content scanners (registered with `sub_43A3A4`); **engine.*** = stateful engines;
**pattern.*** = policy-supplied pattern tables compiled/applied by `sub_42B3F8`. The pattern *contents* (frida/
xposed/substrate names) ship in the encrypted policy blob (`ncgw.dat`/`ncgu.dat`/server push) — no such literals
exist in the native string pool (verified: zero hits for frida/xposed/substrate/magisk/gum/27042).

### 3.1 Anti-debug
| check | addr | mechanism |
|---|---|---|
| TracerPid/PPid parse | 0x34E808 | `/proc/%d/status` via direct openat; fgets+sscanf on needles `unk_8EFA10/30/50` (strings 0x1F5130/0x1F5170/0x1F2560/0x1F3BB0) |
| self /proc keep-open | 0x3ECBCC | fd-cached /proc/self/{cmdline,status,task}; SDK>23 gate |
| Java debugger | 0x355CDC | reflection: `Debug.isDebuggerConnected` (0x1F5BE0/0x1F5C80), `Build.IS_DEBUGGABLE` (0x1F5F20/0x1F2880), `FLAG_DEBUGGABLE` (0x1F2EE0) |
| watcher.debugger | policy hub | periodic (key 0x1F61A0) |
| ptrace | 0x3F0D14 / 0x3EFE08 | seize/interrupt targets; detach-all self-defense |
| signal tripwire | 0x435B1C | §2.2 — any fault → controlled kill + report |

### 3.2 Anti-Frida / anti-hook / anti-injection
| check | addr | mechanism |
|---|---|---|
| maps pattern scan | 0x843AAC | `/proc/%d/maps` (0x1F4920) opened once, fd + shared lock held; scanf fmt at 0x26261B (`%lx-%lx %4s …`); matched vs `pattern.maps` |
| pattern compiler + whitelist | 0x42B3F8 | builds `pattern.maps`/`pattern.loadedmodule`/`pattern.inputdevice`/`pattern.iconhash` incl. `whitelist` (0x1F48E0) |
| thread-name scan | 0x34F31C | `/proc/%d/comm`, `/proc/%d/task/*/comm` (0x1F4BF0/0x1F4E30) |
| loaded-module scan | 0x83BFB8 / 0x83DEF4 | dl_iterate_phdr (0x43674C) + dlsym helpers; module-of-address; `libhoudini.so` (0x1F5020) is a pattern entry |
| inline/GOT hook detection | 0x3E1644 (watcher.hooking, 0x1F26D0) | read-only snapshot diff (sub_83A8D4) of module code regions; report via 0x4433AC |
| DexClassLoader audit | 0x3829EC | reflection on `dalvik/system/DexClassLoader` (0x1F5B60) + `currentActivityThread` (0x1F5C40) |
| watcher.tracer / watcher.hooking / watcher.threadname | policy hubs | periodic |

### 3.3 Anti-root
- `engine.rooting` (0x1F30A0): su/superuser binary + `ro.build.*` property checks via `__system_property_get`
  (PLT 0x846000; users 0x375098/0x382168/0x3823A4/0x395AE8/0x80EB88/0x80EEBC) and `getProperty` (0x1F3DD0);
  `engine.loadedmoduleex` (0x1F5840).
- `watcher.rootshell` (0x1F5F80) periodic; `watcher.adbmacro` (0x1F5960) — ADB-macro tooling;
  `adb_enabled` property check at 0x3AD6A0 (string 0x1F4270).
- SELinux context via `/proc/%d/attr/current` (0x1F5110, builders in 0x34DBA4).

### 3.4 Integrity
| check | addr | mechanism |
|---|---|---|
| signature chain | 0x355CDC–0x35BBB0 family | `PackageInfo.signatures`/`signingInfo`, `Signature.toByteArray` (0x35AE80), `Signature[]` walk (0x35B280), `getSigningCertificateHistory` (0x35870C), `GET_SIGNATURES`/`GET_SIGNING_CERTIFICATES`, `hasMultipleSigners` (0x35BBB0) — multi-signer = tamper |
| watcher.integrity | hub | `.ncgpver` (0x1F4880) vs `ncgp-version` policy — loader/module agreement |
| watcher.tamperlocator | hub | tamper locator |
| scanner.iconhash / scanner.zipentry / scanner.textfile | hub (0x43A3A4) | APK icon hash; APK entry CRC (`res/raw/` 0x1F44F0, `.dex` 0x1F4100); config/text scan |
| watcher.scanmemory | hub | runtime memory tamper scan |
| **inotify file watch** | 0x3DFBE8/0x3E0398/0x3D0AB0 | live fs-event watching of tracked files (§2.2) |

### 3.5 Emulator / virtualization (beyond GPA's)
- `watcher.virtualenv` (0x1F5720); `libhoudini.so` presence (observed kill cause on the test rig); device scanners
  `scanner.sensor`/`inputdevice`/`usbdevice`/`systemfeature`/`macaddress` + `Build.SUPPORTED_ABIS` + Display metrics
  (`Display.getMetrics`, `Display.Mode.getPhysicalHeight`, `densityDpi`).
- Native results exported: **GetLongData(0x3000001)** = is_emulator (1=real / 2=emulator; 0x3712D4→0x37EB30,
  flag byte `unk_8F07A8+72`); **GetStringData(0x2000002)** = emulator-type string (0x370B70→0x37F804) — the value
  UE4 fetches via `GameActivity.AndroidThunkJava_GetEmulatorType()` → `INCGuard.requestString(65538)`.
- Java-side companion detectors (mop/internal/EmulatorDetector dex_1, corp.ncsoft.tempest.EmulatorDetector dex_2)
  are catalogued in `analysis/dex_triage.md` — not duplicated here.

### 3.6 Network / env misc
- `vpn_state` (0x1F3450 → report builder 0x36D3F8); `cert_info` (0x1F2EF0) + `pinning_list` (0x1F34D0 → 0x401860 /
  0x4155A0) — certificate pinning backed by the bundled OpenSSL.
- Time integrity: NTP via `time.google.com`/`time.aws.com`/`time.android.com`/`time.cloudflare.com` (0x1F2C40 etc.)
  + `log-date-server` (0x1F3780) vs local clock in the report engine. No dedicated "speedhack" check — time skew
  feeds reports.
- **No hardware attestation**: zero SafetyNet / Play Integrity / KeyStore attestation strings in the pool (verified).

### 3.7 /proc machinery (shared builders 0x34DBA4)
`/proc/%d`, `/proc/%d/stat`, `/proc/%d/task/%d/stat`, `/proc/%d/attr/current`, `/proc/%d/cmdline` (0x1F50D0–0x1F5180);
task walkers 0x34D91C / 0x3CFBC8 (`smaps`/`maps` knobs 0x1F2BE0/0x1F2E90); cmdline reader 0x34EDD8.

## 4. String obfuscation

- The whole string pool (file 0x1B0D9C–0x26278C inside PH1) is **encrypted at rest and stays encrypted in memory**;
  each string is decrypted on demand inside the `std::string` ctor `sub_81EC14`→0x81ECC8.
- Scheme (recovered + re-verified, `scripts/ncgm_strdec.py`): per-string **CBC record** using a **custom 32-round
  128-bit block cipher** (KDF/pre-whitening 0x8213C4 with S-box at 0x261C48; schedule dispatch 0x81EEC8;
  block decrypt 0x821DF4; encrypt 0x82154C; CBC wrapper 0x822810 `D(C_i)^C_{i-1}`, IV for block 0; CFB encrypt
  0x822AB0 for outbound crypto). Key = 32 B at 0x1F3560‖0x1F3900
  (`d5516eecd2ec594f04a7fc96343a485c affd212e0dc037b8f67f3510730812e3`), IV = 16 B at 0x1F4490
  (`1e2f36445a6471879cafb4cedce2f004`). Records are 16-byte aligned/padded, back-to-back. Verification:
  re-encrypting `E("com/ncsoft/ncgm/" ^ IV)` reproduces the ciphertext at 0x1F56E0.
- Result: 6,071 records attempted; **641 clean plaintext strings** (`artifacts/ncgm_strings.txt`) covering every
  JNI name/signature, all detection vocabulary, policy keys, report/S3 constants; the rest are failed-alignment
  records (kept, with garbage, in `analysis/ncgm_pool_all_strings.{txt,json}`).
- This is the module's **own** scheme — independent of NCGP `LoadS` (Java strings) and of Janus (libUnreal).
- Pool is *never* decrypted in place; ~1,200 call sites of the decrypting ctor.

## 5. JNI surface and policy engine

### 5.1 RegisterNatives table (0x8F1330, 20 methods) — decompiled/verified
| # | method | sig | native |
|---|---|---|---|
| 1 | SetJavaPolicyItem | (NmJavaPolicyItem, MacroSpec, pattern_condition)Z | 0x3A0494 |
| 2 | SetInstance | (NmClient)Z | 0x3A04E0 |
| 3 | SetContext | (Context)Z | 0x3A0588 |
| 4 | Initialize | (String)Z | 0x3A0628 |
| 5–10 | OnCreate/OnDestroy/OnStart/OnStop/OnPause/OnResume | (policy-triple)Z | 0x3A0808/0x3A08AC/0x3A0950/0x3A09F4/0x3A0A98/0x3A0B3C |
| 11 | OnEvent | (String,String)Z | 0x3A0BE0 |
| 12 | GetStringData | (I)String | 0x3A0D60 → 0x370B70 |
| 13 | GetLongData | (I)J | 0x3A0EB8 → 0x3712D4 |
| 14 | PutHouseData | (String)Z | 0x3A0FA4 → 0x375118 |
| 15 | NotifyEvent | (I)Z | 0x3A1098 → 0x374C28 |
| 16 | SetSendHandler | (J)Z | 0x3A113C → 0x3751B0 |
| 17 | ReceiveHandler | ([B,I)I | 0x3A11DC → 0x385204 (UE4 callback `qword_8F04F0`) |
| 18 | GameInteraction | ([B,I)I | 0x3A12D4 → 0x3751C4 |
| 19 | SetPluginPolicyHandler | (J)I | 0x3A13C8 → 0x3751FC |
| 20 | PutData | (I,String,String,String)V | 0x3A1460 |

(Java declares 22 natives; 20 registered. `NmClientLite` (0x1F6160) has no second RegisterNatives site — likely dead/
alternate config; unresolved.) Lifecycle codes 1–6 (create/destroy/start/stop/resume/pause) → dispatcher 0x3733B8.

### 5.2 Native ID dispatch (decompiled — corrects the earlier deep report)
- **GetStringData** (`0x370B70`) handles **only 0x2000001–0x2000003**: 0x2000001 = policy JSON pair fetch;
  0x2000002 = emulator-type string; 0x2000003 = native policy string for reports. Any other ID → 0.
- **GetLongData** (`0x3712D4`) handles **only 0x3000001/0x3000002**: is_emulator flag (1/2) and companion status long.
- The **0x4000001–0x4000005 `GetDeviceData` IDs are 100% Java-implemented** in `NmClient` (config JSON element 0 /
  full report JSON / policy JSON / exception-buffer / crash-buffer) — despite the task brief and the earlier report
  implying native handling. Verified: no native code path accepts 0x400000x.
- NotifyEvent IDs: 0x1000001 force-report, 0x1000002 data-change, 0x1000008 watch-list drained (Java-side `o0`/`w0`).

### 5.3 Policy machinery
- Policy blob parsed at init; diagnostics "ParsePolicy Policies fail" (0x1F5F60 @ 0x414788) / "ParsePolicy Bowmore
  fail" (0x1F58A0 @ 0x4117A4) — **"Bowmore"** is the policy-format codename. Category IDs registered by numeric
  class (Watchdog registers {0x13,0x14,0x15} via 0x404D2C; watchers via `sub_425CC0`/`sub_426864`; scanners via
  `sub_43A3A4`; numeric values via `sub_370270`).
- **detect_action parser 0x425160** (decompiled): string compare chain against pool strings —
  "instant_suicide"→2, "suicide"→1, "nomessage_suicide"→3, "appinfo_show"→5, else 4; and an on/off gate
  (`*(result+4)`: "on"→1, "off"→0) that enables/disables the watcher.
- **Native NmJavaPolicyItem** (SetJavaPolicyItem → 0x3A2B74 + 0x3A1C88): converts the Java policy item + MacroSpec +
  pattern_condition into native entries; native code pokes the Java objects' fields via cached `jfieldID`s. Java-side
  macro runtime (`m0`, 4 worker threads, `*_max` budgets, `repeat_interval`/`delay`, `enable_condition` device-string
  match) is documented in [ncguard-java.md](ncguard-java.md) and `analysis/ncguard_java.md`.
- Server push: `POLICY_ONLINE` (0x1F2BF0 @ 0x412790) gates online policy updates.

### 5.4 Sanction / response actions
1. **KillProcess lambda** 0x40AD08 (mangled `…KillProcess…NmDetectAction…`): policy delay (`sub_8461F0(1e9×n)`),
   final report (0x36D334 + 0x3F9050), then `exit_group()` + `kill(pid, SIGKILL)`.
2. **SDS arming** 0x40AF20: reads `bypass-suicide`/`bypass-sds` (0x1F3FE0/0x1F3FF0), logs "Self-Destruction
   System ON" (0x1F54E0), schedules the policy timer, wires `counterattack` (0x1F2DA0) — ptrace-seize + kill(9)
   reaping (0x3EF0B0/0x3E633C) of offending pids.
3. **Signal-handler kill** 0x43531C: any fault → Java `Process.killProcess(myPid())` (explains the observed runtime
   SIGSEGV→clean-exit behaviour). `instant_suicide`/`nomessage_suicide` = no-toast variants; `appinfo_show` = app-info
   screen; `toastMessage` (0x1F2BB0) = user-visible locale toast ("Action Required!\nSecurity Policy Violation…").

## 6. Reporting / collection

- Feedback queue singleton `unk_8EFE60` (ctor 0x4432C0; enqueue 0x4433AC/0x4433B4; drain 0x443468). Categories:
  `feedback_data` (0x1F3510), `report_data` (0x1F4590), `ncgp_data` (0x1F4B90), `detection/data` key prefix
  (0x1F4BB0), `uncaught-exception` (0x1F5D80), `std_exception_report_env` (0x1F5440) — C++ terminate hook as backup.
- Transport: **AWS S3 / Firehose** (`s3` 0x1F30C0, `firehose` 0x1F25B0, `region` 0x1F48F0, `AWS4-HMAC-SHA256
  Credential=` 0x1F61C0 @ 0x42DD80). Endpoint/bucket/keys come from policy/server (no plaintext URLs in the pool).
  Static OpenSSL 3.x + pinning_list provide the TLS.
- In-band game channel: **STOMP** (`com.ncsoft.socket.stomp`, Java) over the UE4 byte channel —
  `GameInteraction`/`ReceiveHandler`/`SetSendHandler`/`SetPluginPolicyHandler` register native↔UE4 callbacks
  (`qword_8F04F0` invoked via 0x385204). `PutHouseData` (0x375118) ingests UE4 telemetry JSON; `GetGameDataString`
  (0x39E2C8) reads back.
- Throttling/policy keys: `feedback_report_interval_mins`, `waiting_report_done_ms`, `enable_report`,
  `log-count`, `received-login-token-count`, `login-token-list`, `response_token`, `Initialize4AppInit`.
- Timestamps anchored to NTP (§3.6). Report content: device fingerprint (Java `n0`: Build.*, signature hash,
  ANDROID_ID hash, debug flags), sensors, game data, policy, package/process, UUID.

## 7. Anti-tamper / self-protection

- **Rest-state encryption**: code 0x347280–0x84598C + rodata 0x1B0D9C–0x26278C inner-encrypted on disk (H≈8.00);
  PH4 private data 0x8FC000–0x9734E8 (475 KB, H=7.997) is **still ciphertext even in the live dump** — different key
  layer. Full ADRP+ldr scan of .text: **no libncgm code references the PH4 range** — no page-decryptor, no
  SIGSEGV-driven demand decryptor (rt_sigaction appears exactly once, the crash handler). `INIT_ARRAY`/`FINI_ARRAY`
  zeroed on disk. ⇒ PH4 on-demand decryption + relocation lives in **libncgp.so** (the loader); libncgm consumes it
  via loader-populated relocated pointers and the `0xC500C00E` bridge. No second-stage blob is unpacked by libncgm
  itself (the `.inner.ro/.inner.rw/.inner.rx` artifacts are reconstructions of the module's own mappings).
- **Anti-dump**: code-page zeroing 0x435780 — raw-syscall mprotect(RW) → fill pages (constant 1918987876 → random
  via 0x844CD4) → cache-flush 0x80EAB8 → mprotect(RX).
- **Canary tripwire**: TPIDR_EL0+40 frame canary everywhere; mismatch → 0x845B80 obfuscated re-entry (§2.1).
- **Syscall-only I/O** for all security logic (§2.2) — immune to libc-level Frida hooks.
- **Self-integrity**: watcher.integrity / watcher.tamperlocator / scanner.iconhash / scanner.zipentry / signature
  chain / `.ncgpver` agreement / inotify live file watch / watcher.scanmemory.
- **Watchdog stack**: 0x420514 (3 sub-watchers, policy {0x13,0x14,0x15}, thread "Watchdog"); child-process watchdog
  via clone/wait4(WNOHANG)/kill(9) (0x3E5880/0x3E5D60/0x3E633C, key `child_fail`).
- **Anti-instrumentation of the module itself**: direct syscalls, fd-cached /proc, snapshot diff hook detection.

## 8. iOS iOSWrapper cross-reference (sibling research `ios-ncguard-research`)

| aspect | Android libncgm | iOS iOSWrapper |
|---|---|---|
| version marker | `.ncgmver` = `2026.09.02.7d5b59af` | policy version `2026011499` / deploy `2026011415`; legacy `com.gamania.iOS.local` `2022071899` |
| policy codename | **"Bowmore"** (`ParsePolicy Bowmore fail`) | policy envelopes decoded to JSON (seed + XOR-ish transform, key table @0x322CF4) |
| naming | S3 keys `detection/data`, category `ncgp_data` | report backend S3 region ap-southeast-1, bucket **`ncgm-tw-log`** |
| endpoints | policy-supplied (no literals); AWS4-HMAC-SHA256 | `bunnahabhain.ncsoft.com` (CloudFront/HTTPS) — same whisky-themed codename family as "Bowmore" |
| detect actions | suicide/instant_suicide/nomessage_suicide/appinfo_show/toast | anti-debug→`suicide`, jailbreak/integrity→`log` |
| jailbreak/root | engine.rooting + watchers | 116-pattern jailbreak list (67 fs artifacts, 9 openability, 27 dylibs, 8 symlinks, 5 URL schemes) |
| integrity | signature chain, icon/zip/text scanners | main executable + iOSWrapper hash, scan list |
| device data | GetDeviceData 0x4000001–5 (Java) | 19 configured device properties |
| attestation | none | none observed |

Shared DNA: same policy vocabulary (watcher/scanner/engine, detect_action, suicide ladder), same S3/firehose
reporting, same whisky-codename culture (Bowmore/bunnahabhain). Difference: iOS policy ships as compiled-in
encrypted JSON envelopes; Android policy arrives via packed assets + server push (`POLICY_ONLINE`) and is parsed
natively ("Bowmore" format). The `ncgm-tw-log` bucket name matches the Android module's own name (ncgm) — same
backend family.

## 9. Evidence index (primary)

- JNI_OnLoad 0x39E024 (decompiled): dual path, magic 0xC500C00E, bridge 0x376A50.
- Bridge table 0x376A50 (decompiled): 7 fn ptrs at 0x8F03D8–0x8F0408.
- GetStringData 0x370B70 (decompiled): IDs 0x2000001/2/3 only.
- GetLongData 0x3712D4 (decompiled): IDs 0x3000001/2 only; 1=real/2=emulator.
- detect_action parser 0x425160 (decompiled): 1=suicide, 2=instant_suicide, 3=nomessage_suicide, 5=appinfo_show, default 4.
- watcher.hooking 0x3E1644 (decompiled): read-only snapshot diff → report.
- inotify subsystem 0x3DFBE8/0x3E0398/0x3D0AB0 (decompiled): init + add_watch + registration sweep.
- Import xref census (PLT-resolved in IDA): mprotect↔OpenSSL only; dlsym↔scanner helpers only; 36 pthread_create sites.
- String pool: `artifacts/ncgm_strings.txt` (641 clean), full set `analysis/ncgm_pool_all_strings.json` (6,071 records),
  xrefs `analysis/ncgm_string_xrefs.json`.

## 10. Open items / unverified hypotheses

- **PH4 key schedule** lives in libncgp.so — needs the live libncgp dump (out of scope; see `docs/ncpacker-loader.md`).
- **2 "missing" natives** vs the Java-side count of 22 (`NmClientLite`?) — needs the NCGP runtime dex (absent from
  the memory dump; `analysis/dex_triage.md`).
- inotify **watch targets** are policy-driven (registered via 0x3D0AB0 from a policy list); exact default path list
  not recovered (would require the decrypted policy blob).
- Pattern-table contents (frida/xposed/substrate literals) ship encrypted in `ncgw.dat`/`ncgu.dat` or server push —
  not present in any artifact yet.
- Whether `NmClientLite` is live config or dead code — unverified.
- GPA sibling (`libncgpa.so`) remains emulator-only telemetry per `docs/gpa-client.md`; no shared-code finding revised here.
