# Function map

Consolidated address tables. VA == file offset for all listed binaries (single LOAD base).

## libUnreal.so — NCPacker trampoline stub (IDA instance s7w7)

| Address | Symbol | Recovered role |
|---:|---|---|
| `0x25F40` | `Init()` | Janus-decode `dlsym`, resolve into `g_dlsym` std::function |
| `0x27440` | `GetCurrentModuleName()` | Own module path via `dl_iterate_phdr` |
| `0x275A8` | `GetContainingMappedModulePath(a,b)` | Scan `/proc/self/maps` for r-x line whose path contains both substrings |
| `0x27B30` | `ANativeActivity_onCreate` | Entry: Init → maps scan → `dlopen(path, RTLD_NOLOAD)` → dlsym `ANativeActivity_onCreate` → forward call |
| `0x26124` | `JanusString::JanusString(vector&&)` | Wrap encoded bytes (seed byte = 109 at obj+0) |
| `0x261C4` | `JanusString::GetDecodedString()` | Decode pipeline entry |
| `0x28068` | `JanusString::GetJanusData()` | Return pair<int,vector> at obj+8 |
| `0x28098` | `JanusString::Janus2Text(pair)` | XOR loop: `b ^= 109 + len` |
| `0x27EB0` | `JanusString::JanusString()` (default) | `seed = 109` |
| `0x28410` | `ROTString::GetRotatedString()` | ROT wrapper |
| `0x286C4` | `ROTString::rot(vector)` | Caesar shift by obj[0] on letters only |
| `0x28340` | `ROTString::ROTString(StringWrapper)` | |
| `0x284A0` | `ROTString::String2Vector` | |
| `0x5A9C8` | `g_dlsym` | std::function<void*(void*, char const*)> global |

Janus-encoded data: file `0x18890` (sscanf fmt), `0x188AE` (export name).

## libncgpa.so — GPA telemetry/policy client (IDA instance 0gsb)

Full table in [gpa-client.md](gpa-client.md). Headline addresses:

| Address | Role |
|---:|---|
| `0x239060` | `JNI_OnLoad` (stores JavaVM, no RegisterNatives) |
| `0x239078`–`0x239740` | `GPA_*` C API surface (Init/Tick/Push*/Set*/Enable*) |
| `0x23DC88` | GPA singleton ctor (wires ~12 sub-objects) |
| `0x253624` | Sender config ctor: endpoints + HMAC key @ `0x179706` |
| `0x255718` | Auth token builder (HMAC-SHA256 → hex → base64) |
| `0x28E1FC` | Emulator detector orchestrator (one-shot) |
| `0x28C2F0` / `0x28CFA4` / `0x28D290` / `0x28D5DC` / `0x28DA50` / `0x28DC30` | E1 props · E3 mounts · E4 cpuinfo · E5 file sweep · E2 x86 ABI · E6 houdini |
| `0x24280C` | Metric watchdog (`"GPA - detect abnormal"`) |
| `0x584DE8` / `0x584E00` | Issues vector / emulator_type global |

## libncgm.so — NCGuard module (IDA instance d23r)

Full map in [ncguard-module.md](ncguard-module.md). Headline addresses:

| Address | Role |
|---:|---|
| `0x39E024` | `JNI_OnLoad` — dual personality: `System.loadLibrary` path vs `0xC500C00E` libncgp handshake → 7-fn bridge table @ `0x8F03D8` |
| `0x8F1330` | RegisterNatives table (20 `NmClient` methods) |
| `0x425160` | `detect_action` parser: 1=suicide, 2=instant, 3=nomessage, 5=appinfo_show, default 4 |
| `0x40AF20` | SDS arming ("Self-Destruction System") + counterattack |
| `0x40AD08` | KillProcess lambda (report → `exit_group`+SIGKILL) |
| `0x435B1C` | Signal tripwire (SIGILL/TRAP/ABRT/BUS/SEGV/CHLD → Java killProcess) |
| `0x3DFBE8`/`0x3E0398`/`0x3D0AB0` | inotify file-watch subsystem |
| `0x3F0D14` | ptrace seize/interrupt self-defense |
| `0x3E1644` | `watcher.hooking` — read-only snapshot diff (no libc hooks installed) |
| `0x843AAC` | `/proc/%d/maps` pattern scan |
| `0x34F31C` | thread-name scan (`/proc/%d/task/*/comm`) |
| `0x34E808` | TracerPid/PPid parse |
| `0x370B70` | `GetStringData` — IDs `0x2000001–3` only |
| `0x3712D4` | `GetLongData` — IDs `0x3000001/2` (1=real, 2=emulator) |
| `0x4432C0` | feedback queue singleton (S3/firehose, AWS4-HMAC-SHA256) |
| `0x8213C4` | string KDF; pool CBC decrypt chain `0x822810`→`0x821DF4` |
| `0x1F3560`/`0x1F3900` | string key (16+16 B); IV @ `0x1F4490` |
| `0x8FC000–0x9734E8` | PH4 private data — ciphertext even live (key schedule lives in libncgp) |

## libncgp.so — NCPacker loader (IDA instance cn4o)

Full analysis in [ncpacker-loader.md](ncpacker-loader.md) / `analysis/libncgp_loader.md`.

| Address | Role |
|---:|---|
| `0x34824C` | `JNI_OnLoad` (booby-trapped entry; real body at `0x348250`) |
| `0x349600` | `Java_com_ncsoft_ncgp_NCGPDexLoader_FindLibrary` |
| `0x599968` | string decryptor entry (key `0x15FF20‖0x1601D0`, IV `0x160860`, CBC) |
| `0x5C07E0` / `0x5C09C8` / `0x5C0D80` | payload fetch / index lookup / generic blob cryptor (CFB, name-folded keys) |
| `0x596328` / `0x593E2C` / `0x5978D4` / `0x596D58` | custom-128 KDF / key schedule / CBC wrapper / block op ("NCGP" cipher) |
| `0x5BA1CC` / `0x5BE204` | hook driver / 64-byte hook-record builder (`&dlopen` slot at hook-obj+224) |
| `0x599338` | thread self-renaming (`prctl(PR_SET_NAME)`) |
| `0x653AE8` | `.ncgpver` = `2026.07.23.db444dff` |

## libncgm.full.so — NCGuard module (reconstructed inner-decrypted)

Full analysis in [ncguard-module.md](ncguard-module.md). Headline addresses:

| Address | Role |
|---:|---|
| `0x39E024` / `0x39E1A8` | `JNI_OnLoad` (libncgp handshake `*reserved==0xC500C00E` → 7-fn bridge) / `JNI_OnUnload` |
| `0x8F1330` | RegisterNatives table — 20 `NmClient` natives |
| `0x81EC14` | encrypted-string `std::string` ctor (choke point) |
| `0x822810` / `0x822AB0` | CBC decrypt wrapper (x3=IV, x4=ctx) / CFB encrypt wrapper |
| `0x8213C4` / `0x821DF4` / `0x81EEC8` | key schedule / block D / 16-24-32 key-len dispatch (32 rounds) |
| `0x1F3560‖0x1F3900` / `0x1F4490` | string-pool key / IV |
| `0x34E808` | TracerPid/PPid check |
| `0x355CDC` | Java-debugger reflection check |
| `0x3F0D14` / `0x3EFE08` | anti-ptrace (PTRACE_SEIZE+INTERRUPT / DETACH-all) |
| `0x843AAC` | `/proc/%d/maps` scan (fd cached + whitelist) |
| `0x34F31C` | thread-name scan (`/proc/%d/task/*/comm`) |
| `0x83BFB8` | module walker (libhoudini etc.) |
| `0x435B1C` / `0x43531C` | sigaction bridge → Java `killProcess` |
| `0x40AD08` / `0x40AF20` | kill lambda (report → `exit_group`+`SIGKILL`) / SDS arming |
| `0x425160` | detect_action codes: 1 suicide, 2 instant, 3 nomessage, 4 default, 5 appinfo |
| `0x3712D4`→`0x37EB30` | `GetLongData 0x3000001` = is_emulator |
| `0x370B70` | device-data string-policy dispatch (0x400000x) |
| `0x8F04F0` | SetSendHandler/ReceiveHandler game-channel pointer |

## libnccr.so — crash reporter (IDA instance wu8t)

| Address | Symbol |
|---:|---|
| — | `Java_com_ncsoft_crashreport_BreakpadManager_{InitBreakPad,WriteMinidump,Terminate,CrashNullReference}` |
| — | `LoadModuleFile` (73-byte-record module/hash table) |

## classes.dex stub (IDA instance ilj8)

| Class | Methods |
|---|---|
| `com.ncsoft.ncgp.NCGPAppComponentFactory` | `<clinit>` (loadLibrary), 6× `instantiate*` → `NCGP.Init` |
| `com.ncsoft.ncgp.NCGPApplication` | `attachBaseContext` → `NCGP.Init`; `onCreate` gated on `NCGP.Load()` |
| `com.ncsoft.ncgp.NCGP` | `static native Object Init(Object[])`; `static native boolean Load()` |
| `com.ncsoft.ncgp.R` | empty |
