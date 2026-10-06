# Architecture

## Overview

AION 2 Android loads through a five-layer protection stack owned by NCSoft. The Android
framework entry points are Java classes in the 3 KB stub dex; all real work happens in
`libncgp.so` (packer/loader), which decrypts and maps the game binary and the hidden DEX,
while `libncgpa.so` (GPA) collects telemetry and enforces server-pushed policy.

```text
zygote / system_server
  └─ ActivityThread handles launch of com.ncsoft.aion2
       └─ android:appComponentFactory = NCGPAppComponentFactory   [static: loadLibrary("ncgp")]
            ├─ instantiateApplication → NCGP.Init({classLoader, appInfo})   (native, libncgp)
            ├─ instantiateActivity / Provider / Receiver / Service → NCGP.Init(...)
            └─ NCGPApplication.attachBaseContext → NCGP.Init({this, ctx})
                 └─ NCGP.Load() == true → super.onCreate() allowed
                      │
                      ▼ native (libncgp.so)
                 hook install (dlopen / android_dlopen_ext / ART ClassLoader)
                 decrypt assets/ncgp/ncg{e,n,p,w}.dat  (AES + zlib)
                 map real classes.dex  → NCGPDexLoader
                 decrypt libUnreal_.so (76 MB) → map r-x under .../app_ncgl/...libUnreal.so
                 decrypt libncgm_.so   (NCGuard module) → map
                      │
                      ▼ framework resumes
                 NativeActivity (UE4) loads libUnreal.so  (the stub)
                      └─ ANativeActivity_onCreate:
                           scan /proc/self/maps for r-x path containing "/app_ncgl" + own name
                           dlopen(path, RTLD_NOLOAD) → dlsym("ANativeActivity_onCreate")
                           → jump into the real game binary
                                │
                                ▼
                 libncgpa.so (GPA) starts GPA_Thread:
                     emulator detection → is_emulator/emulator_type
                     metrics watchdog, policy pull (/tsunami.gpa/policies),
                     reports → sdk.gpa.ncsoft.com (HTTPS) + UDP 61101
```

## Layer inventory

| Layer | Artifact | Owns |
|---|---|---|
| Stub DEX | `classes.dex` (3 KB, 4 classes) | Entry wiring only; delegates everything to `NCGP.Init/Load` |
| Packer / loader | `libncgp.so` | JNI bridge, `NCGPDexLoader`, dlopen hooks, all payload decryption, in-memory ELF mapping |
| Trampoline | `libUnreal.so` | Forwards `ANativeActivity_onCreate` to decrypted game image |
| Game | `libUnreal_.so` (encrypted) | UE4 runtime + game logic (post-decrypt) |
| NCGuard module | `libncgm_.so` (encrypted) | In-game protection module loaded through the same packer |
| Telemetry/policy | `libncgpa.so` (GPA) | Emulator detection, metric watchdog, server policy, reporting |
| Crash reporter | `libnccr.so` | Breakpad minidumps + logcat/maps capture; passive |
| Assets | `assets/ncgp/*.dat` | Encrypted payloads: packed DEX (ncge), native module (ncgn), params (ncgp), watchlist (ncgw) |
| Content | `assets/main.obb.png` | Plaintext ZIP of UE content; extension camouflage only |

## Boot sequence (chronological)

1. **Package install** — split APKs; native libraries extracted to the app's native lib dir.
   `libUnreal_.so` / `libncgm_.so` sit on disk fully encrypted.
2. **Process start** — `NCGPAppComponentFactory.<clinit>` → `System.loadLibrary("ncgp")`.
3. **Component factory callbacks** — every instantiation (`Application`, `Activity`,
   `Service`, `Receiver`, `Provider`, `ClassLoader`) is routed through native
   `NCGP.Init(Object[])`; the returned object replaces the framework default.
4. **`NCGPApplication.attachBaseContext`** → `NCGP.Init({this, context})`;
   `onCreate` is gated on `NCGP.Load()` returning true.
5. **Loader phase** (inside libncgp, details in `analysis/libncgp_loader.md` when finalized):
   decrypt `assets/ncgp/*.dat`, install the real DEX via `NCGPDexLoader`, decrypt +
   map `libUnreal_.so` and `libncgm_.so`, register them so later `dlopen` resolves.
6. **Game launch** — the now-active real `GameActivity`/NativeActivity requests
   `libUnreal.so`; the stub's `ANativeActivity_onCreate` forwards into the mapped image
   found via `/proc/self/maps` (path substring `/app_ncgl`).
7. **GPA runtime** — `GPA_Thread` collects device environment, runs one-shot emulator
   detection, pulls policy, streams metrics.

## Trust boundaries

- The stub DEX ↔ libncgp boundary is the single pivot: patching `NCGP.Init/Load` semantics
  or the factory callbacks changes every downstream decision.
- `libncgpa.so` trusts its caller: `GPA_SetEmulatorType` overrides detection, and the
  policy engine only *advises* via core messages — enforcement is game-side.
- The stub ↔ real binary boundary is memory-only: the decrypted game ELF exists only in
  process address space; on-disk it is always ciphertext.

## Known unknowns

- Exact on-disk/container format of the encrypted payloads and key provenance — owned by
  the libncgp.so deep-dive (`analysis/libncgp_loader.md`, in progress).
- Server-side policy semantics (what sanctions `/tsunami.gpa/policies` can trigger).
- Whether additional RASP lives in the packed real DEX (Java layer) — pending dex unpack.
