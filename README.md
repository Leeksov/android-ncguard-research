# AION 2 Android Protection Research

Reverse-engineering research for NCSoft's Android protection stack in **AION 2**
(`com.ncsoft.aion2`, version `1.0.51`, versionCode 69), an Unreal Engine mobile MMORPG.
The work covers the in-house **NCPacker** (ELF packer + dex protection), the **NCGuard /
GPA** telemetry-policy client, the **NCCR** crash reporter, and the trampoline stub that
bridges the Android loader to the packed game binary.

Sample source: XAPK (`AION2_1.0.51_apkcombo.com.xapk`, split APK: base + `config.arm64_v8a`
+ `config.en` + `config.mdpi` + `obbassets`).

> Research repository. Contains analysis only — no game assets, keys beyond what the
> shipped client embeds, or ready-made bypasses.

## Key findings

- The base `classes.dex` is a **3 KB stub with 4 classes**; the real application DEX is
  packed. Protection entry points: `com.ncsoft.ncgp.NCGPApplication` +
  `NCGPAppComponentFactory` (`appComponentFactory`), which `System.loadLibrary("ncgp")`
  and delegate every component instantiation to native `NCGP.Init()` / `NCGP.Load()`.
- The real game binary is shipped **fully encrypted** as `libUnreal_.so` (76 MB, entropy
  ~7.95 end to end, no plaintext metadata); the loadable `libUnreal.so` (3.2 MB) is an
  unstripped **trampoline stub** that forwards `ANativeActivity_onCreate` to the decrypted
  image once `libncgp.so` has mapped it under a path containing `/app_ncgl`.
- String obfuscation **Janus** recovered and decoder implemented:
  `XOR(byte, (109 + len) & 0xFF)` → ROT13 over letters. Verified against 6 known
  plaintexts inside the stub.
- `libncgp.so` (8.7 MB) is the packer/loader core. Its crypto is **not AES** (the AES
  strings belong to a statically linked OpenSSL 3.x) but a **custom 128-bit block cipher
  with a 32-byte key**, registered as a named algorithm `"NCGP"`. Strings: CBC, key blob
  @ `0x15FF20`, IV @ `0x160860`. Payloads (`.dat` files, `libUnreal_.so`, `libncgm_.so`):
  CFB mode, per-blob key = master key XOR-folded with the blob name; master key lives
  encrypted inside `ncgp.dat`. Loader self-code is control-flow-flattened.
  Version `2026.07.23.db444dff`.
- `libncgpa.so` (5.7 MB) is NCSoft's **GPA telemetry/policy SDK** — *not* a classic
  anti-cheat: zero native root/frida/debugger detection; its only detection surface is
  **emulator identification** (6 checks, 9 emulator families) plus a metric watchdog.
  Reporting: HTTPS `sdk.gpa.ncsoft.com` + UDP 61101, HMAC-SHA256 bearer with a key
  embedded in the client.
- `libnccr.so` is a passive google-breakpad crash collector (no network, no RASP).
- **`libncgm` is the real NCGuard and it is double-encrypted**: the file on disk is
  outer-encrypted; the extracted 10 MB image still carries an **inner CBC layer**
  (code 0x347280–0x84598c, on-demand PH4 data). Recovered live from process memory and
  reconstructed (`libncgm.full.so`, 100% code coverage). Highlights:
  - 6,071 encrypted string records in the pool, **641 cleanly recovered** (CBC, key
    `0x1F3560‖0x1F3900`, IV `0x1F4490`); the string pool stays ciphertext in memory and
    is decrypted on demand inside the `std::string` ctor (~1,200 call sites);
  - 20 `NmClient` JNI natives + a libncgp handshake bridge (magic `0xC500C00E`);
  - full detection catalog: TracerPid/PPid, `/proc/*/maps` + thread-name scans,
    module walker (libhoudini), Java-debugger reflection, root/SELinux probes,
    signature/multi-signers/zip-entry/icon integrity, virtual-env heuristic bundle;
  - suicide pipeline: signal-handler → Java `killProcess` / `exit_group`+`SIGKILL`,
    SDS ("Self-Destruction System") armed at init, detect_action codes 1/2/3/4/5;
  - reports to S3/firehose with AWS4-HMAC-SHA256 under `detection/data`;
  - anti-frida gate confirmed behaviorally: **libncgm never loads under Frida**.
- Java layer (29 dex images dumped; 4 are app code): `com.ncsoft.ncgm` (INCGuard,
  InitiatorEx, NmClient, NmJavaPolicyItem macro engine over declarative JSON policies
  from AES-encrypted `R.raw.bowmore`/`R.raw.policies`), two emulator detectors
  (`mop/internal`, `corp/ncsoft/tempest`), UE4 bridge `GetEmulatorType()`; the real
  `GameActivity` and OBB downloader live in the smallest app dex. `GetDeviceData`
  0x4000001–5 is **Java-implemented** — the native side only serves 0x200000x string
  and 0x300000x long IDs. NCGuard init itself lives in the missing NCGP runtime dex.

## Repository layout

```text
apk/
  AION2_1.0.51_apkcombo.com.xapk      original split package
  xapk_extracted/                     unzipped XAPK (base apk + splits + manifest.json)
  base_apk/                           base APK contents (stub dex, assets/ncgp/*.dat)
  libs/                               extracted arm64-v8a .so set
docs/
  architecture.md                     protection layer map, boot sequence
  ncpacker-stub.md                    libUnreal.so trampoline analysis
  janus-obfuscation.md                string obfuscation algorithm + decoder
  ncpacker-loader.md                  libncgp.so: custom cipher, hooks, flattening
  ncguard-module.md                   libncgm: the real NCGuard (detections, suicide)
  ncguard-java.md                     com/ncsoft/ncgm Java side, macro policy engine
  gpa-client.md                       libncgpa.so telemetry/policy client
  dex-analysis.md                     dumped dex triage + Java-side protections
  crash-reporter.md                   libnccr.so + dex stub
  ncgm-rebuild.md / unreal-rebuild.md live-memory ELF reconstruction methodology
  function-map.md                     address tables across all binaries
analysis/                           generated data only (string pools, xrefs, dex histograms)
scripts/
  janus_decode.py                     Janus decoder CLI
  elf_sections.py                     ELF section/entropy dumper
  triage_hist2.py                     minimal dex class histogram parser
  ncgp_*.c/py                         native harness, Unicorn emu, KPA sweep, string tools
  ncgm_*.py                           libncgm string-pool decryptors + xref DB
  rebuild_ncgm.py / rebuild_unreal.py live-memory ELF reconstruction
  frida_dump_ncgp_keys.js             runtime key-dumper (for reference devices)
jadx_out/                           decompiled stub dex (4 classes)
jadx_dex/                           decompiled real app dexes (dex_0/1/2/23)
```

## Components at a glance

| Component | Size | Role |
|---|---:|---|
| `libncgp.so` | 8.7 MB | NCPacker loader: JNI bridge, dex loader, dlopen hooks, custom-cipher decrypt |
| `libUnreal.so` | 3.2 MB | Trampoline stub (unstripped, DWARF) |
| `libUnreal_.so` | 76 MB | Real UE4 game binary, **encrypted** |
| `libncgm_.so` | 4.0 MB | NCGuard module, **encrypted** |
| `libncgpa.so` | 5.7 MB | GPA telemetry/policy SDK (emulator detection) |
| `libnccr.so` | 0.9 MB | Breakpad crash reporter |
| `classes.dex` (base) | 3 KB | 4-class stub |
| `assets/ncgp/ncge.dat` | 2.1 MB | encrypted (likely packed real dex) |
| `assets/ncgp/ncgn.dat` | 4.5 MB | encrypted (~ size of `libncgm_.so`) |
| `assets/ncgp/ncgp.dat` | 7.3 KB | encrypted params/config |
| `assets/ncgp/ncgw.dat` | 1.3 KB | encrypted (watchlist/web?) |
| `assets/main.obb.png` | 123 MB | plaintext ZIP of UE content (name camouflage only) |

## Unpacked runtime artifacts

Captured from a live run on a rooted arm64 emulator (snb_root AVD, frida-server 17.11.0).
The game self-decrypts into its private dir at startup and **unlinks `libncgm.so`
immediately after load** (anti-dump); both binaries and all 29 in-memory dex images were
recovered anyway:

```text
unpacked/
  libUnreal.dec.so     213 MB  outer-decrypted UE4 game binary (partially inner-encrypted)
  libUnreal.full.so    213 MB  live-memory reconstruction, full code coverage
  libncgm.dec.so       9.9 MB  outer-decrypted NCGuard (inner layer still encrypted)
  libncgm.full.so      9.9 MB  live-memory reconstruction, 100% code coverage
  libncgm.inner.*.bin           raw live segment dumps used for reconstruction
  libunreal_live/               raw live segment dumps of the game binary
  dex/dex_0..28.bin   ~180 MB 29 dex images dumped from process memory (dex\n039)
```

Extraction notes: `app_ncgl_<rand>/libUnreal.so` stays on disk (pulled directly);
`libncgm.so` is unlinked right after load (anti-dump) — caught with an on-device race
script; the **inner** CBC layer of both modules only decrypts in memory, so the final
images were captured with an on-device `process_vm_readv` helper (no
ptrace, invisible to anti-debug) polling for new anonymous r-x mappings in the 1–2 s
window before the NCGuard suicide fires; dex images were found via `Memory.scan` for
`dex\n` and written from the frida agent. The packer also leaves `app_ncgm_pattern/`,
`app_ncgm_report/` (empty at capture) and a `ncgt_<rand>/` dex-temp dir in its files dir.

## Documentation

Start with [docs/architecture.md](docs/architecture.md), then the component deep-dives:
[ncpacker-stub.md](docs/ncpacker-stub.md), [gpa-client.md](docs/gpa-client.md),
[janus-obfuscation.md](docs/janus-obfuscation.md), and the consolidated
[function-map.md](docs/function-map.md).

## Related work

- iOS counterpart research: `Leeksov/ios-ncguard-research` (iOSWrapper RASP — XOR
  strings, policies, anti-debug). The Android GPA client is a different codebase with a
  different threat model; findings do not transfer one-to-one.
- NCPacker Windows PE version documented by k0mkc (2026-09-17, hatenablog): XOR-48 + LZ77
  in a `.ncg0` section. The Android port uses a different container (full-file encryption
  with a custom 128-bit block cipher, CFB payloads with name-folded keys, no plaintext
  metadata).
