# AION 2 Android — libnccr.so + classes.dex stub recon

Date: 2026-10-05 · Scope: recon level · IDA: `wu8t` (libnccr.so), `ilj8` (classes.dex)

## 1. libnccr.so — NCSoft crash reporter (google breakpad, static)

- SHA256: `712c2d9d1096f6f41a42556a451a3ddb66a237534c4bb453ba235e2f39d55ef0` (ARM64, 898KB, 2538 funcs)
- Thin NCSoft wrapper (~5 exports) around a complete, unmodified-looking `google_breakpad` (ExceptionHandler, LinuxDumper, LinuxPtraceDumper, MinidumpFileWriter, even CrashGenerationClient / microdump code present).

### JNI exports (`com.ncsoft.crashreport.BreakpadManager`)
| Export | Address | Behavior |
|---|---|---|
| `InitBreakPad` | 0x49078 | `InitBreakPad(JNIEnv*, jclass, jstring dumpDir, jstring moduleFile)` → Caches JNIEnv in `qword_E40B0`; `GetStringUTFChars` both args; calls `LoadModuleFile(moduleFile)` (returns 1 ok / 2 fail); builds `MinidumpDescriptor` from **dumpDir passed in from Java** (no hardcoded path); installs `ExceptionHandler(descriptor, nullptr, sub_49288, nullptr, install_handlers=true, -1)`. Post-dump callback `sub_49288` is an empty stub returning 0 — **no upload from native**. |
| `WriteMinidump` | 0x492e4 | Calls `ExceptionHandler::WriteMinidump()` on the singleton if initialized. |
| `CrashNullReference` | 0x492d8 | Deliberate crash test: `*(int*)0 = 1`. |
| `Terminate` | export listed; trivial teardown (not analyzed, recon-level). |

### Minidump destination
- No hardcoded directory or URL in the .so. Dump dir comes from Java at init; breakpad writes `<dumpDir>/<uuid>.dmp` (`.dmp` @ 0xb8470 in `MinidumpDescriptor::UpdatePath`).
- **No network imports at all** (import table = LIBC + `__android_log_write` only; no socket/connect/SSL). Any server upload is done by the Java/other-NC layer, not this lib.

### NCSoft customizations (beyond stock breakpad)
- `LoadModuleFile` (0x496fc): reads a binary blob (count + 73-byte records = 40-byte name + 33-byte hash) into `g_vecModuleHash` — a module-name→hash table, presumably embedded into minidumps for symbol identification. Input file path supplied by Java. Not anti-tamper logic — pure metadata.
- `sub_534D0` (0x534d0): after every dump write, runs `system("logcat -d -v time >> <dumpfile>.logcat")` (log tag `NCCR`, "[Gathering Logcat] %s"). Logcat is appended to a sibling file next to the .dmp.
- `sub_537A8` (0x537a8, ~7KB): hooked into breakpad's `WriteMinidump` paths alongside the logcat gatherer; references `maps` and `/sys/devices/system/cpu/present|possible` — copies process map list + CPU topology into the dump as extra streams.
- Both hooks are wired into `WriteMinidump` (xref sites @ 0x53154/0x5315c, 0x55628/0x55630).

### /proc, anti-tamper, inter-component
- `/proc/self/maps` access is stock breakpad (`LinuxDumper::EnumerateMappings` @ 0x51158, via `/proc/<pid>/maps` built in `BuildProcPath`) — needed to write the minidump, not a RASP check.
- **No references to libncgp / libncgpa / nprotect / hackshield** in this .so; no tamper checks, no ptrace of other processes, no IPC. It is purely a passive crash collector.
- Data collection beyond crash data: logcat buffer (system-wide, appended to crash bundle) + memory map + CPU info inside the minidump — all crash-context, nothing telemetry-like.

## 2. classes.dex — 3KB bootstrap stub (com.ncsoft.ncgp)

SHA256: `e9812f02f1017229768086ff3dc2c7cb64bc9343402028eb11b4376790db8819` — 4 classes, 18 methods (15 concrete + 3 natives), full decompile saved to `analysis/dexstub_decomp/decompiled.c`.

### Native methods (implemented in libncgp.so, out of scope here)
- `static native Object Init(Object[] args);` — proto `([Ljava/lang/Object;)Ljava/lang/Object;` (dex name `NCGP.Init@LL`)
- `static native boolean Load();` — proto `()Z` (dex name `NCGP.Load@Z`)

### Class structure
- **`NCGPAppComponentFactory`** (extends `android.app.AppComponentFactory`): `<clinit>` does `System.loadLibrary("ncgp")`. All six `instantiate*` overrides (Activity, Application, ClassLoader, Provider, Receiver, Service) are identical 22-byte stubs: pack args into `Object[]`, call `NCGP.Init(args)`, check-cast result to the component type and return. → libncgp **intercepts every component instantiation** via the manifest's `appComponentFactory` wiring.
- **`NCGPApplication`** (extends `android.app.Application`): `<clinit>` also `System.loadLibrary("ncgp")`. `attachBaseContext` = super + `NCGP.Init({this, context})`. `onCreate` = `if (NCGP.Load()) super.onCreate();` — **Application.onCreate is gated on native Load() returning true** (abort/hang path if the protection says no). Remaining lifecycle overrides (`onConfigurationChanged`, `onLowMemory`, `onTerminate`, `onTrimMemory`) are plain super calls.
- **`NCGP`**: holder for the two native methods above; no other code in the dex.
- **`R`**: empty resources class, private ctor.

### Manifest wiring (confirmed structurally)
`android:appComponentFactory="com.ncsoft.ncgp.NCGPAppComponentFactory"` + `android:name="com.ncsoft.ncgp.NCGPApplication"` are the only entry points this dex provides; everything else happens in `libncgp.so`.

## Takeaway
- `libnccr.so` is a benign, self-contained breakpad build: writes `.dmp` + `.logcat` to a Java-supplied directory, zero networking, no anti-tamper, no coupling to the NC guard libs. Lowest-risk component of the set.
- `classes.dex` is a pure trampoline: the entire anti-cheat surface for the stub APK lives in `libncgp.so` (`NCGP.Init` for component instantiation hook, `NCGP.Load` as the onCreate gate).
