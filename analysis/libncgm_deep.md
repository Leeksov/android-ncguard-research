# libncgm.so (NCGuard in-game module) — definitive analysis (inner-decrypted)

Binary: `unpacked/libncgm.full.so` — 10,355,080 bytes, ARM64 ELF, SONAME `libncgm.so`, build `2026.09.02.7d5b59af` (`.ncgmver`).
Decompilation: `analysis/libncgm_full_dec.c` (14,969 functions; code 0x345860–0x84598C).
Supersedes: `analysis/libncgm_deep_outer.md` (outer NCPacker layer only). Everything below is verified against real, inner-decrypted code.

Artifacts produced by this analysis (all in repo):
- `scripts/ncgm_strdec.py` — Unicorn harness that runs the module's own cipher routines.
- `scripts/ncgm_pool_decrypt.py`, `scripts/ncgm_pool_fullpass.py` — bulk string-pool decryptors.
- `scripts/ncgm_xrefs.py` — ADRP xref scanner (pool string → function).
- `analysis/ncgm_pool_all_strings.txt` / `.json` — **6,071 decrypted strings with addresses**.
- `analysis/ncgm_string_xrefs.json`, `analysis/ncgm_detection_xrefs.txt` — string→function cross-references.

---

## 1. String / decryption layer

The whole string pool (file 0x1B0D9C–0x26278C, inside PH1) is **encrypted at rest** and stays encrypted in memory; every string is decrypted on demand when wrapped into a `std::string`.

### 1.1 Building blocks (all in the 0x81xxxx–0x84xxxx helper range)

| routine | addr | role |
|---|---|---|
| string ctor (decrypting) | `sub_81EC14` → `0x81ECC8` | `std::string` ctor; flag=1 selects decrypt path |
| KDF / pre-whitening | `0x8213C4` | permutes/XORs key bytes (uses S-box at 0x261C48), then calls schedule dispatcher |
| key schedule dispatch | `0x81EEC8` | picks expansion by key length: 16/24/32 bytes → `0x81F748`/`0x820484`/… |
| block decrypt D | `0x821DF4` | self-contained, reads a 0x300-byte expanded key + round count @ ctx+0x300 |
| block encrypt E | `0x82154C` | inverse block op |
| CBC decrypt wrapper | `0x822810` | `D(C_i) ^ C_{i-1}`, first block `D(C_0) ^ IV` (arg order: x0=dst, x1=src, w2=len, **x3=IV, x4=ctx**) |
| CFB encrypt wrapper | `0x822AB0` | `C_i = E(chain) ^ P_i` (used for outbound/report crypto) |

### 1.2 Keys

- **Key** = 32 bytes at `0x1F3560` ‖ `0x1F3900`
  (`d5516eecd2ec594f04a7fc96343a485c affd212e0dc037b8f67f3510730812e3`).
- **IV** = 16 bytes at `0x1F4490`
  (`1e2f36445a6471879cafb4cedce2f004`).
- Each string is a **standalone CBC record**, 16-byte aligned/padded; record block 0 uses the fixed IV, later blocks chain within the record. Records sit back-to-back in the pool.

### 1.3 Recipe (replicated in `scripts/ncgm_strdec.py`)

1. Emulate `0x8213C4(key, 0x20, ctx)` under Unicorn (binary mapped 1:1 at base 0, TPIDR_EL0 → zeroed TLS so the stack-guard check passes) → 0x300-byte schedule at ctx, round count 0x20 (32 rounds).
2. Emulate `0x822810(dst, ct, len, IV, ctx)` per record.
3. Verified by re-encrypting known plaintext: `E("com/ncsoft/ncgm/" ^ IV)` == ciphertext at 0x1F56E0.

Result: 6,071 strings recovered, including every JNI name/signature, all detection vocabulary, policy keys, and report/S3 constants. The string ctor is called ~1,200× in the decompilation; pool contents are never decrypted in place.

### 1.4 Selected decoded strings (address → plaintext)

- JNI: `0x1F56E0 com/ncsoft/ncgm/NmClient`, `0x1F6160 com/ncsoft/ncgm/NmClientLite`, `0x1F5320 com.ncsoft.ncgp.NCGP`
- Anti-debug: `0x1F2560 TracerPid:`, `0x1F3BB0 PPid:`, `0x1F5BE0 Debug.isDebuggerConnected`, `0x1F5C80 isDebuggerConnected`, `0x1F5F20 Build.IS_DEBUGGABLE`, `0x1F2880 IS_DEBUGGABLE`, `0x1F2EE0 FLAG_DEBUGGABLE`, `0x1F6680 android/os/Debug`, `0x1F64A0 /proc/self/status`, `0x1F5400 /proc/self/cmdline`, `0x1F2800 /proc/self/task`
- Anti-frida/hook: `0x1F26D0 watcher.hooking`, `0x1F3300 pattern.maps`, `0x1F3640 maps`, `0x1F2E90 /maps`, `0x1F2BE0 smaps`, `0x1F3D50 "modules"`, `0x1F4920 /proc/%d/maps`, `0x1F4BF0 /proc/%d/comm`, `0x1F4E30 /proc/%d/task`, `0x1F48E0 whitelist`, `0x1F5020 libhoudini.so`, `0x1F64E0 pattern.loadedmodule`, `0x1F66E0 pattern.inputdevice`
- Anti-root: `0x1F30A0 engine.rooting`, `0x1F5F80 watcher.rootshell`
- Integrity: `0x1F64C0 watcher.integrity`, `0x1F5980 watcher.tamperlocator`, `0x1F5DE0 scanner.iconhash`, `0x1F6720 pattern.iconhash`, `0x1F2770 signingInfo`, `0x1F3CD0 SigningInfo`, `0x1F52A0 Signature[] length`, `0x1F57E0 Signature[] element`, `0x1F5940 PackageInfo.signingInfo`, `0x1F5B40 Signature.toByteArray`, `0x1F5DA0 getSigningCertificateHistory`, `0x1F60E0 GET_SIGNING_CERTIFICATES`, `0x1F28B0 MultipleSigners`, `0x1F6700 hasMultipleSigners`, `0x1F6040 PackageInfo.signatures`, `0x1F2ED0 GET_SIGNATURES`, `0x1F4880 .ncgpver`, `0x1F3B30 ncgp-version`, `0x1F4D80 ncgp.so`
- Emulator/virtualization: `0x1F5720 watcher.virtualenv`, `0x1F5020 libhoudini.so`, display metrics probes (`Display.getMetrics`, `Display.Mode.getPhysicalHeight`, `densityDpi`, `Build.SUPPORTED_ABIS` @0x1F5CC0, `SUPPORTED_ABIS`), `scanner.sensor` @0x1F26F0, `scanner.usbdevice` @0x1F6440, `scanner.systemfeature` @0x1F6240, `scanner.inputdevice` @0x1F5460, `scanner.macaddress` @0x1F60A0, `ro.build.version.sdk`
- Responses: `0x1F48D0 suicide`, `0x1F2F10 instant_suicide`, `0x1F6180 nomessage_suicide`, `0x1F3FE0 bypass-suicide`, `0x1F3FF0 bypass-sds`, `0x1F3A00 detect_action`, `0x1F54E0 Self-Destruction System ON`, `0x1F2DA0 counterattack`, `0x1F2BB0 toastMessage`, `0x1F31E0 Watchdog`, `0x1F31F0 killProcess`, `0x1F5A20 android/os/Process`, `0x1F3160 myPid`, `0x1F3D10 (I)V`
- Reporting: `0x1F3510 feedback_data`, `0x1F4590 report_data`, `0x1F4B90 ncgp_data`, `0x1F4BB0 detection/data`, `0x1F25B0 firehose`, `0x1F61C0 AWS4-HMAC-SHA256 Credential=`, `0x1F2C40 time.google.com` (NTP), `0x1F3780 log-date-server`, `0x1F5F00 feedback_report_interval_mins`, `0x1F55C0 waiting_report_done_ms`, `0x1F5200 received-login-token-count`, `0x1F5F60 ParsePolicy Policies fail`, `0x1F58A0 ParsePolicy Bowmore fail`, `0x1F2BF0 POLICY_ONLINE`, `0x1F3AC0 NCGM_START`, `0x1F3AE0 NCGM_FEEDBACK`, `0x1F26B0 APP_START`, `0x1F25C0 Login`, `0x1F25D0 ReportedUser`, `0x1F5440 std_exception_report_env`, `0x1F5D80 uncaught-exception`, `0x1F4F50 action_source`, `0x1F4710 changedStatus`, `0x1F4770 child_fail`
- Watchdog: `0x1F30B0 watchdog.env`, `0x1F4B40 watchdog.wat`, `0x1F4CB0 watchdog.done`, policy keys `log-count` @0x1F30D0, `interval` @0x1F3740, `expire` @0x1F4F40, `threshold` @0x1F49D0, `waiting_report_done_ms`…
- /proc parsers: `0x1F50D0 /proc/%d`, `0x1F50E0 /proc/%d/stat`, `0x1F50F0 /proc/%d/task/%d/stat`, `0x1F5110 /proc/%d/attr/current`, `0x1F5130/0x1F5170 /proc/%d/status`, `0x1F5180 /proc/%d/cmdline`, maps scanf format `0x26261B "%lx-%lx %4s %*lx %*x:%*x %*lu%*[ ]%*s"`
- Obfuscated C++ lambda names appear inline (e.g. `…KillProcessE14NmDetectActionE3$_3` @ sub_40AD08) — hash-style symbol obfuscation, useful as semantic landmarks.

## 2. JNI surface

### 2.1 JNI_OnLoad @ 0x39E024 — dual personality

- **Loader handshake**: if `reserved != NULL && *(u64*)reserved == 0xC500C00E` (libncgp magic), it skips JNIEnv setup and returns the **bridge API table** built by `sub_376A50` @ 0x376A50: 7 function pointers at `qword_8F03D8` — `sub_376538` (core init + status byte), `sub_376388` (policy apply + callback `(0x140000|flag)`), `sub_376660` (string-keyed map insert), `sub_376930`/`sub_37682C`/`sub_3769C0` (lazy-init of the manager singletons), `sub_376264` (spawn worker thread). This is how libncgp drives libncgm post-load.
- **Normal path** (`System.loadLibrary`): GetEnv(65542) → `sub_3760B0` (once-init of core `unk_8F0418` via `sub_846220` once-guard) → `sub_39ED5C` (the real body below).
- **JNI_OnUnload** @ 0x39E1A8: `sub_3A2E50` check → `sub_3761D4` → tears down managers (`sub_81EE48` ×4 on 0x8F1278–0x8F12C0).
- All JNI bodies use a stack-guard canary via TPIDR_EL0+40; mismatch → `sub_845B80` "failure path" that re-enters the caller with corrupted frame (an anti-tamper tripwire, not normal stack checking).

### 2.2 RegisterNatives — `com/ncsoft/ncgm/NmClient`, 20 methods

Single registration site (`JNIEnv+1720` at 0x39ED5C+0xB6C); static table at `0x8F1330`. Names/signatures below are **decrypted verbatim**; native impls verified:

| # | name | signature | native @ |
|---|---|---|---|
| 1 | SetJavaPolicyItem | (NmJavaPolicyItem, MacroSpec, pattern_condition)Z | 0x3A0494 |
| 2 | SetInstance | (NmClient)Z | 0x3A04E0 |
| 3 | SetContext | (Context)Z | 0x3A0588 |
| 4 | Initialize | (String)Z | 0x3A0628 |
| 5 | OnCreate | (policy-triple)Z | 0x3A0808 |
| 6 | OnDestroy | » | 0x3A08AC |
| 7 | OnStart | » | 0x3A0950 |
| 8 | OnStop | » | 0x3A09F4 |
| 9 | OnPause | » | 0x3A0A98 |
| 10 | OnResume | » | 0x3A0B3C |
| 11 | OnEvent | (String,String)Z | 0x3A0BE0 |
| 12 | GetStringData | (I)String — `requestString` | 0x3A0D60 |
| 13 | GetLongData | (I)J — e.g. 0x3000001 | 0x3A0EB8 |
| 14 | PutHouseData | (String)Z | 0x3A0FA4 |
| 15 | NotifyEvent | (I)Z | 0x3A1098 |
| 16 | SetSendHandler | (J)Z | 0x3A113C |
| 17 | ReceiveHandler | ([B,I)I | 0x3A11DC |
| 18 | GameInteraction | ([B,I)I | 0x3A12D4 |
| 19 | SetPluginPolicyHandler | (J)I | 0x3A13C8 |
| 20 | PutData | (I,String,String,String)V | 0x3A1460 |

Notes:
- The 6 lifecycle methods all carry the 144-byte policy-triple signature (decompiler slot aliasing makes m5–m10 show the same sig variable, but the table build is explicit); lifecycle event codes are 1=create, 2=destroy, 3=start, 4=stop, 5=resume, 6=pause (`sub_3733B8(core, arg, code)`).
- Java-side count is 22 natives; only 20 are registered here. `com/ncsoft/ncgm/NmClientLite` (0x1F6160) exists in the pool but has **no second RegisterNatives site** — the remaining 2 are presumably `NmClientLite` stubs resolved differently or dead configuration; flag for the Java-side pass.
- Every native re-validates the core singleton through the `byte_8F0508` once-guard + `sub_845BC0` lock — the module is built to survive partial initialization.

## 3. Architecture

- **Core singleton** `unk_8F0418` (constructed `sub_376B60`, dtor `sub_376E30`) — the NCGM engine: owns policy storage, watchers, JNI global refs (`qword_8F1270` = JavaVM).
- **Manager singletons** (all lazy-init via the same guard idiom): `unk_8F0800` (`sub_438F08` — string/table store), `unk_8F0AD8` (`sub_400830` — policy/report engine, used by Watchdog), `xmmword_8F0DE8` (`sub_438B64`), `unk_8EFE60` (`sub_4432C0` — feedback/report queue), `unk_8EF900` (JNI method cache), plus per-feature objects at `unk_8F07A8` (feature flags), `unk_8EFA10/30/50` (procfs needles).
- **Direct syscalls everywhere** (`linux_eabi_syscall`, SVC inline): openat, read, close, lseek, fstatat, getpid/getppid/gettid, kill, ptrace, mprotect, mmap, munmap, clone, wait4, pipe2, socket/sendto/recvfrom/setsockopt/connect, getrandom, prctl, rt_sigaction, exit/exit_group, faccessat, utimensat, mkdirat, fsync, ftruncate, dup. libc is used for alloc/string only — syscall-table hooks (Frida `Interceptor.attach` on libc) miss most of the security logic.
- All I/O paths open files with `openat(AT_FDCWD, path, …)` directly and cache fds in check objects (e.g. /proc files are opened once and kept — both a performance and a tamper-resistance measure).

## 4. Detection catalog (real code, address-verified)

Naming: **watcher.\*** = periodic/behavioral watchers, **scanner.\*** = on-demand content scanners, **engine.\*** = stateful engines, **pattern.\*** = regex/pattern tables applied by the above. Policy names are keys in the policy blob; every watcher registers itself with `sub_425CC0`/`sub_426864` (policy hub) and scanners with `sub_43A3A4`.

### 4.1 Anti-debug

| check | addr | mechanism |
|---|---|---|
| TracerPid parse | `sub_34E808` @ 0x34E808 | builds `/proc/%d/status` via `sub_34DBA4` (0x34DBA4), opens with direct openat, `fgets` loop + `sscanf` for the `TracerPid:`/`PPid:` needles (`unk_8EFA10/30/50` from 0x1F5130/0x1F5170/0x1F5110) → returns traced pid |
| /proc self-keep-open | `sub_3ECBCC` @ 0x3ECBCC | opens `/proc/self/cmdline`, `/proc/self/status`, `/proc/self/task` (O_DIRECTORY) and keeps the fds in the check object (+384/+388/+392); stores `TracerPid:` needle; SDK>23 gate |
| Java debugger | `sub_355CDC` @ 0x355CDC | reflection bridge executing `android/os/Debug.isDebuggerConnected` / `Debug.isDebuggerConnected` (0x1F5BE0/0x1F5C80) and `Build.IS_DEBUGGABLE` (0x1F5F20), `ApplicationInfo.FLAG_DEBUGGABLE` (0x1F2EE0), `IS_DEBUGGABLE` (0x1F2880) |
| watcher.debugger | policy `sub_425CC0` hub | registers periodic watcher (0x1F61A0) |
| ptrace anti-attach | `sub_3F0D14` @ 0x3F0D14 | for each target pid: `ptrace(PTRACE_SEIZE, pid)` then `PTRACE_INTERRUPT` — both attack (seize dbg) and self-defense (detach-all in `sub_3EFE08` @ 0x3EFE08 walks the traced-pid tree and `PTRACE_DETACH`es) |
| Signal tripwire | `sub_435B1C` @ 0x435B1C | installs handler `sub_435C34`→`sub_43531C` for **SIGILL(4), SIGTRAP(5), SIGABRT(6), SIGBUS(7), SIGSEGV(11), SIGCHLD(17)** via raw rt_sigaction |

### 4.2 Anti-Frida / anti-hook / anti-injection

| check | addr | mechanism |
|---|---|---|
| maps scan | `sub_843AAC` @ 0x843AAC | "pattern.maps" scanner: builds `/proc/%d/maps` (0x1F4920), opens once and **holds the fd + a shared lock**, parses with scanf fmt `0x26261B`, matches regions against pattern table (frida/gadget/xposed/substrate names) |
| pattern.maps + whitelist | `sub_42B3F8` @ 0x42B3F8 | compiles/applies the maps pattern list incl. `whitelist` (0x1F48E0) entries |
| thread-name scan | `sub_34F31C` @ 0x34F31C (`sub_34F418`) | reads `/proc/%d/comm` (0x1F4BF0) / `/proc/%d/task/*/comm` for injector thread names (frida "gum-js-loop"/"pool-frida", gdbus/gmain, etc.) |
| loaded-module scan | `sub_83BFB8` @ 0x83BFB8 | enumerates loaded modules (`sub_83F74C`), resolves containing module of key addresses, matches `pattern.loadedmodule` (0x1F64E0); `libhoudini.so` (0x1F5020) is a pattern entry |
| `smaps` / `/maps` knobs | 0x1F2BE0/0x1F2E90 | policy-controlled deeper scans |
| DexClassLoader reflection | `sub_3829EC` @ 0x3829EC | reflects on `dalvik/system/DexClassLoader` (0x1F5B60) + `currentActivityThread` (0x1F5C40) — dynamic-code injection surface audit |
| watcher.hooking | policy 0x1F26D0 | periodic hook watch (inline hook / PLT hooks) |

### 4.3 Anti-root

- `engine.rooting` (0x1F30A0) — root-engine: su/binary/superuser property checks via `getProperty` (0x1F3DD0), `ro.build…` props, `engine.loadedmoduleex` (0x1F5840) extended module scan, `watcher.rootshell` (0x1F5F80) root-shell watcher.
- `/proc/%d/attr/current` (0x1F5110) — SELinux context check (`sub_34DBA4` builders).

### 4.4 Integrity

| check | addr | mechanism |
|---|---|---|
| signature chain | `sub_355CDC` region + policy | `PackageInfo.signatures` / `signingInfo`, `Signature.toByteArray`, `Signature[]` length+element walking, `getSigningCertificateHistory`, `GET_SIGNATURES`/`GET_SIGNING_CERTIFICATES` flags, `hasMultipleSigners`/`MultipleSigners` — multi-signer = tamper (SIGN_INTEGRITY policy) |
| icon hash | `scanner.iconhash` 0x1F5DE0, `pattern.iconhash` 0x1F6720 | APK resource icon hash vs policy |
| zip entries | `scanner.zipentry` 0x1F59C0 | APK entry CRC/name audit (`res/raw/` 0x1F44F0, `.dex` 0x1F4100) |
| text files | `scanner.textfile` 0x1F5BA0 | config/text tamper scan |
| watcher.integrity / watcher.tamperlocator | 0x1F64C0/0x1F5980 | periodic self+environment integrity, libncgp version check via `.ncgpver` (0x1F4880) vs `ncgp-version` policy (0x1F3B30) |
| memory scan | `watcher.scanmemory` 0x1F5B80 | runtime memory tamper scan |

### 4.5 Emulator / virtualization

- `watcher.virtualenv` (0x1F5720): QEMU/virtual-box/cloud-phone environment heuristics.
- `libhoudini.so` presence (0x1F5020) — x86-emulation-on-ARM marker (the observed emulator kill on the test rig).
- Device-attestation scanners: `scanner.sensor` (0x1F26F0), `scanner.inputdevice` (0x1F5460 + pattern 0x1F66E0), `scanner.usbdevice` (0x1F6440 + pattern 0x1F5BC0), `scanner.systemfeature` (0x1F6240), `scanner.macaddress` (0x1F60A0), `Build.SUPPORTED_ABIS`/`SUPPORTED_ABIS` (0x1F5CC0/0x1F2EB0), display metrics (`Display.getMetrics`, `Display.Mode.getPhysicalHeight`, `densityDpi`, `DisplayManager.getDisplays`).
- **GetLongData ID 0x3000001** (`sub_3712D4` @ 0x3712D4) → `sub_37EB30` → cached flag byte at `unk_8F07A8+72` → returns 1/2: this is **`is_emulator`**, consumed by UE4 via `requestString`/`GetLongData`. ID 0x3000002 → `sub_37EE74` (companion status long).

### 4.6 Speed / time

- No explicit "speedhack" string; time integrity uses `time.google.com` (0x1F2C40) NTP + `log-date-server` (0x1F3780) vs local clock skew inside the report engine (`unk_8EFE60`), plus `Build.TIME`-style props (`$VERSION`, `TIME`).

### 4.7 /proc scanners (shared builders in `sub_34DBA4` @ 0x34DBA4)

`/proc/%d`, `/proc/%d/stat`, `/proc/%d/task/%d/stat`, `/proc/%d/attr/current`, `/proc/%d/cmdline` (0x1F5180) — process/thread enumeration for unknown-tool detection (`sub_34D91C`/`sub_3CFBC8` task walkers, `sub_34EDD8` cmdline reader). Syscall-level, fd-cached.

## 5. Policy engine

- **Storage**: policy blob parsed at init (`ParsePolicy Policies fail` / `ParsePolicy Bowmore fail` diagnostics — "Bowmore" is the internal policy-format codename). Categories registered by ID: e.g. Watchdog registers {0x13, 0x14, 0x15} with `sub_404D2C` (`sub_420514`).
- **Hubs**: `sub_425CC0`/`sub_426864` register watcher/engine policy names (all `watcher.*`, `engine.*` strings xref here); `sub_43A3A4` registers `scanner.*`; `sub_370270(core, id)` fetches numeric policy values (used with ids 6, …).
- **Native NmJavaPolicyItem** (`SetJavaPolicyItem` → `sub_3A2B74` + `sub_3A1C88`): converts the Java policy item + MacroSpec + pattern_condition into native policy entries; macros are the Java-side "NmJavaPolicyItem macro engine".
- **detect_action parsing** (`sub_425160` @ 0x425160): the response mapping — policy value `"on"`/`"off"` gates the watcher; the action string maps to **1=suicide, 2=instant_suicide, 3=nomessage_suicide, 5=appinfo_show, default 4** (enumerated compare against 0x1F2F10/0x1F48D0/0x1F6180/0x1F47A0).
- **GetStringData** (`sub_370B70` @ 0x370B70) dispatches string-policy IDs incl. **0x4000001–0x4000004+** (67108865+; e.g. 67108866/67 at 0x37748–0x37770 routed through `qword_8F0420` vtable) — this is the `GetDeviceData` family the Java side exposes as policy IDs 0x4000001–5.
- **Lifecycle events** flow into the engine as codes 1–6 (`sub_3733B8`, 0x3733B8, the 0x17D8-byte dispatcher).

## 6. Detection → response

1. **KillProcess lambda** (`sub_40AD08` @ 0x40AD08, mangled name `…KillProcess…NmDetectAction…`): policy-delay (`sub_8461F0(1e9×n)`), `getpid()`, final report (`sub_36D334`+`sub_3F9050`), then **`exit_group()` + `kill(pid, SIGKILL)` belt-and-braces**. `sub_40AF20` (0x40AF20) arms the SDS: reads `bypass-suicide`/`bypass-sds`, logs "Self-Destruction System ON", schedules the timer from policy, wires `counterattack`.
2. **Signal-handler kill**: any fault (SIGSEGV incl.) → `sub_435C34` → `sub_43531C` (0x43531C): resolves `android/os/Process.myPid()I` + `killProcess(I)V` through the cached JNI refs and kills from Java land. **This explains the observed runtime `SIGSEGV addr 0` in Thread-17**: the module deliberately faults (or trips) on detection; the handler converts it into a clean-ish `Process.killProcess`. `instant_suicide`/`nomessage_suicide` select no-toast/no-message variants; `appinfo_show` shows the app-info screen instead; `toastMessage` (0x1F2BB0) is the user-visible toast path.
3. **Reporting** (parallel to kill): events enqueue into `unk_8EFE60` ("Feedback" category, `sub_4433AC`/`sub_4433B4`) and are exfiltrated via `feedback_data`/`report_data`/`ncgp_data` → **S3/firehose** (`firehose` 0x1F25B0, `AWS4-HMAC-SHA256 Credential=` 0x1F61C0, `detection/data` key prefix), throttled by `feedback_report_interval_mins`, `waiting_report_done_ms`, `enable_report`, with `std_exception_report_env` and `uncaught-exception` hooks (`sub_435780`-era C++ terminate path) as backup channels. `POLICY_ONLINE` (0x1F2BF0) gates server-pushed policy updates; NTP (`time.google.com`) anchors event timestamps.
4. **Counter-attack**: `ptrace(PTRACE_SEIZE/INTERRUPT)` on the offending pid list (`sub_3F0D14`), `kill(pid, 9)` reaping (`sub_3EF0B0`, `sub_3E633C`, `sub_40AD08`), `kill(pid, 0)` existence probes (`sub_3E5D60`).

## 7. Worker threads / watchdog

- Thread factory `sub_376264` (0x376264) (pthread_create wrapper with 32-byte packed arg) — used by the loader bridge too.
- **Watchdog** object `sub_420514` (0x420514): three sub-watchers, categories {0x13,0x14,0x15}, thread name `"Watchdog"` (0x1F31E0) at object+0xE8; driven by policy keys `watchdog.wat`/`watchdog.done`/`watchdog.env`, `interval`, `expire`. Sibling "Okio Watchdog" string (0x1F2CC0) is a decoy/alias thread name.
- `sub_3E5880`/`sub_3E5D60`/`sub_3E633C` (0x3E5880 etc.): child-process watchdog using `clone`/`wait4(WNOHANG|0x40000000)`/`__NR_exit_group`, `kill(child,9)`, policy keys `child_fail`.

## 8. libUnreal interop (game ↔ NCGuard channel)

| export-side JNI | native | effect |
|---|---|---|
| PutHouseData | `sub_3A0FA4` → `sub_375118` | pushes the UE4 "house" payload into the engine |
| SetSendHandler(J) | `sub_3A113C` → `sub_3751B0` | stores UE4 send callback (`qword_8F04F0`) |
| ReceiveHandler([B,I) | `sub_3A11DC` | bounds-checks, GetByteArrayElements → `sub_385204(qword_8F04F0, data, len, 0)` (invokes UE4 handler) |
| GameInteraction([B,I) | `sub_3A12D4` → `sub_3751C4` | game→guard interaction packets |
| SetPluginPolicyHandler(J) | `sub_3A13C8` → `sub_3751FC` | guard→game policy push callback |
| PutData(I,S,S,S) | `sub_3A1460` | typed data ingest (event id + 3 strings) |
| NotifyEvent(I) | `sub_3A1098` → `sub_374C28` | event notify; OnEvent(String,String) → `sub_3708A0` |

## 9. PH4 private data (file 0x8E8000–0x95F4E8 / VA 0x8FC000–0x9734E8)

- Content is high-entropy (7.997 bits/byte) and **not** encrypted with the string-pool scheme (fixed-IV and chained decrypts of the head both yield garbage) — different key layer.
- **No libncgm code references the PH4 VA range** (full ADRP+add/ldr scan of .text, stall-resilient): no page-decryptor, no SIGSEGV-based on-demand decryptor (`rt_sigaction` appears exactly once — the crash-handler in §4.1), no pointer fixups into it. `INIT_ARRAY`/`FINI_ARRAY` are zeroed on disk.
- libncgm consumes that data **only through loader-populated relocated pointers** (`.data.rel.ro`/`.got` are zeroed on disk and filled by libncgp), and through the 7-function bridge exported via the `0xC500C00E` JNI_OnLoad handshake (§2.1).
- **Conclusion**: PH4 on-demand decryption is implemented in **libncgp.so** (the loader that memmaps this module), not in libncgm. The "on-demand" trigger is the module's own access pattern — libncgp maps/decrypts pages as libncgm's relocated pointers are touched (per the NCGP loader design documented in `docs/ncpacker-loader.md`). The `0xC500C00E` handshake + bridge table is the loader↔module control channel. (Reverse the live libncgp dump to recover the PH4 key schedule; out of scope here.)

## 10. Self-protection beyond encryption

- **Code-page zeroing** (`sub_435780` @ 0x435780): `mprotect(RW)` → fill pages with a constant (`1918987876` → random via `sub_844CD4`) → cache-flush (`sub_80EAB8`) → `mprotect(RX)` — anti-dump of decrypted code (this is the UNITY_ANTI_DUMP counterpart inside the module).
- **Crash-handler tripwire** (§4.1): faults anywhere → controlled kill + report (`std_exception_report_env`).
- **Canary re-entry idiom**: every function compares TPIDR_EL0+40 frame canary; mismatch routes through `sub_845B80` into an obfuscated failure path — stack/lambda hooks trip it.
- **Syscall-only I/O** for all security-relevant operations (§3).
- **Self-integrity**: `watcher.integrity`, `watcher.tamperlocator`, `scanner.iconhash`, `scanner.zipentry`, signature-chain monitoring (§4.4), `.ncgpver` agreement with the loader.
- **Watchdog env checks** `watchdog.env` + `engine.rooting` re-arm loop; `Self-Destruction System ON` timer (`sub_40AF20`) as the last-resort kill.

## 11. Correcting the outer report

- `libncgm_full_dec.c` **is** real code now (the outer report's "unusable noise" caveat is resolved); banners ≤0x71xxxx cover the module; the 0x72xxxx–0x845xxx range holds the string/crypto/allocator helpers (used by xref scan, decompile selectively).
- Meta "exports are name-string offsets" caveat stands for the old meta file only.
- Inner encryption is per-string-record CBC + custom 32-round block cipher keyed from .rodata constants (this report), not whole-image CBC as hypothesized.

## 12. Open items

- PH4 key schedule lives in libncgp.so (needs the loader dump to finish).
- The 2 "missing" natives vs the Java-side count of 22 (`NmClientLite`?) need a Java-side confirmation pass.
- `sub_3733B8` (lifecycle dispatcher, 0x17D8 bytes) and `sub_355CDC` (Java-reflection check engine, 0x16F0 bytes) deserve dedicated deep dives; their policy-ID switchboards are only skimmed here.
