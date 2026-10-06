# libncgpa.so — NCSoft GPA client (RASP/telemetry) analysis

- **Binary**: `apk/libs/libncgpa.so` — ARM64 ELF, 5.7 MB, 19,405 functions
- **SHA256**: `6d081d6f4ddee73f3c9dfb6dc9f8f2440cfe374b5bd285aafe533c4f674da8e8`
- **Java package**: `com.ncsoft.ncgpa` (AION 2, `com.ncsoft.aion2` v1.0.51)
- **Internal codename**: *GPA* (NCSoft in-house SDK). Build path leak: `/Users/gamedev/github/gpa-client/GPA/Misc/Protocol/protocol/metrics.pb.cc` @ `0x179823`. "GDT" = the report protocol ("GPA GDT SendDeviceEnvironment_GDT").
- **Note**: unlike the iOS *iOSWrapper* (XOR strings, PT_DENY_ATTACH, jailbreak checks, bunnahabhain.ncsoft.com), this Android module contains **no root / frida / xposed / debugger / hook / signature-verification logic in native code**. Its RASP surface is almost entirely **emulator/x86-translation detection** plus a heavy telemetry + server-policy engine. Root/frida-style checks, if any, must live in the Java `com.ncsoft.ncgpa.*` classes or another library. VA == file offset throughout.

---

## 1. JNI surface

| Address | Symbol | Notes |
|---|---|---|
| `0x239060` | `JNI_OnLoad` | Trivial: stores `JavaVM*` in `qword_5845E0`, returns `JNI_VERSION_1_6` (65542). **No RegisterNatives**, no JNINativeMethod table — JNI is done through a hand-rolled JNIEnv vtable wrapper. |
| `0x28f57c` | `Java_com_ncsoft_ncgpa_LowMemoryWatcher_nativeOnTrim(JNIEnv*,jclass,jint)` | Only `Java_*` export. Dispatches through atomic fn-ptr `qword_584E70`/`qword_584E78` (installed later). |
| `0x28f5dc` | (JNI helper) | Reflectively loads `com.ncsoft.ncgpa.LowMemoryWatcher`, calls `ClassLoader.loadClass` + `start(Landroid/content/Context;)V` — i.e. the Java-side watcher is *started from native*, and its trim events flow back through `nativeOnTrim`. |

C exports (full list, all thin wrappers over the GPA singleton at `qword_5845E8`):

`GPA_Init 0x239078` · `GPA_UnityInit 0x239108` · `GPA_InHouseEngineInit 0x23919c` · `GPA_TestConsoleInit 0x2391f8` · `GPA_Release 0x239248` · `GPA_Start 0x239278` · `GPA_Validation 0x23929c` · `GPA_UnityValidation 0x2392c4` · `GPA_Tick 0x2392f0` · `GPA_PushClientData 0x239348` · `GPA_PushAction 0x239370` · `GPA_PushImageData 0x23939c` · `GPA_SetCountryCode 0x2393d4` · `GPA_SetGameName 0x2393fc` · `GPA_SetPackageName 0x239424` · `GPA_SetNpId 0x23944c` · `GPA_SetNpLoginName 0x239474` · `GPA_SetEmulatorType 0x23949c` · `GPA_AddTestPing 0x2394c4` · `GPA_GetCoreMessage 0x2394fc` · `GPA_CoreMessageReadComplete 0x239524` · `GPA_OnPause 0x23954c` · `GPA_OnResume 0x239570` · `GPA_EnableGPA 0x239594` · `GPA_EnableNetwork 0x2395c0` · `GPA_GetPublicIPText 0x239618` · `GPA_AddCustomMetric 0x239640` · `GPA_SetCustomMetricValue_Int 0x239670` · `_Float 0x2396a4` · `_Str 0x2396d4` · `GPA_CustomMetricSubValueBegin 0x239714` · `End 0x239740`

## 2. Initialization chain

- `GPA_Init` (`0x239078`) → `operator new(0x1280)` singleton → ctor `sub_23DC88` wires ~12 sub-objects: metric watchers (3×72 B array), collector `sub_264D88`, JNI wrapper `sub_282F10`, sender config `sub_24F488` = **`sub_253624`** (endpoints + HMAC key, §5), policy `sub_253624`/`sub_2657B4`, device-environment object `sub_2784C4` (holds the detector state at globals `0x584D28`–`0x584E00`).
- `sub_23E3F0` (called by `GPA_Init`): arms a **1-second timer** (`v3 = 1000000000` ns, `sub_275B48`) and starts the worker whose thread name is `"GPA_Thread"` (`0x170174`, spawned via `sub_275C14`).
- `.init_array` (`0x5700e8`–`0x570178`, 18 ctors): static initializers that **build the emulator signature lists** (`sub_281740` brand table, `sub_281A54`/`sub_282554`/`sub_2827F8`/`sub_282A3C`/`sub_282C80` file/property lists), the issues-vector ctor `sub_28F380`, plus `OPENSSL_cpuid_setup` (`0x2c09fc`).
- `GPA_Tick` → `sub_23FE40` main loop; `sub_241CF0` → `sub_24280C` metric watchdog ("GPA - detect abnormal", `0x174921`) — fires when a watched metric exceeds a policy threshold 3× (`sub_24F9B8`==3) and pushes a core message to the game.
- Detector orchestrator **`sub_28E1FC`** runs once (guarded by the issues vector being empty) from the device-info collector **`sub_28351C`** (which gathers Build.MODEL/MANUFACTURER/BOARD, telephony operator, MAC/IP via `getifaddrs`, then calls the 6 checks below).

## 3. Detection catalog

All results are appended as `"- Detected <reason>"` strings to a global `std::vector` at `qword_584DE8/584DF0` (bss) and, where applicable, set **`dword_584E00` = emulator_type**. Token constants are hidden as immediates (see §4). File offsets == VAs.

| # | Check (addr) | Mechanism | Evidence / matched artifacts |
|---|---|---|---|
| E1 | **Build-property match** `sub_28C2F0` | `__system_property_get` of `ro.build.product` (list @ `0x584D48`), manufacturer (`0x584D68`), device (`0x584D88`), hardware (`0x584DA8`) → case-insensitive compare vs brand lists; `ro.bootloader` == `"nox"` sets type 2 | `"- Detected Product/Manufacturer/Device/Hardware/Bootloader: "` @ `0x158444`/`0x1686bf`/`0x160794`/`0x15d32a`/`0x165205` |
| E2 | **x86 ABI** `sub_28DA50` | `ro.product.cpu.abilist` contains `"x86"` (imm `0x3878`+`'6'`) | `"- Detected x86 Architecture"` @ `0x14d5eb` |
| E3 | **VM mounts** `sub_28CFA4` | parses `/proc/mounts`, memchr `"vboxsf"` (imm `0x786F6276`+`"sf"`) | `"- Detected VM Module in Mounts"` @ `0x15d340` |
| E4 | **cpuinfo hypervisor/host CPU** `sub_28D290` | parses `/proc/cpuinfo`: `"hypervisor"` flag (imm `0x7369767265707968`), `"amd"`, `"intel"` → x86 host on ARM device | `"- Detected Hypervisor in cpuinfo"` @ `0x174ae5`, `"- Detected Host CPU in cpuinfo"` @ `0x171aff` |
| E5 | **Emulator file sweep** `sub_28D5DC` | `fopen` each path in list @ `0x584D28` (built in `sub_281A54` etc.); also `opendir("/data/property/")`, flag any entry containing `"nox"` | `"- Detected Emulator File: "` @ `0x159f1a`, `"- Detected Nox Property File"` @ `0x171b1e`; paths incl. `/system/xbin/bstk` `0x14d59f`, `/system/bin/nox*` `0x15684b`–`0x179797`, `/system/lib/libhoudini.so` `0x1686d9`, `/dev/qemu_pipe` `0x17b0b0`, `goldfish` `0x1732cf`, `dev/socket/qemud` `0x171aaf`, `/system/bin/droid4x` `0x15505f`, `/system/bin/genybaseband` `0x169dbf`, `/system/bin/KOPLAYER.ini` `0x16cf88`, `/system/lib/memuguest.ko` `0x173271`, `/system/phoenixos` `0x168656`, `/system/app/LDAppStore/LDAppStore.apk` `0x169d99`, `/data/.bluestacks.prop` `0x17328a`, `/boot/bstmods/bstpgaipc.ko` `0x159ece`, `/dev/memufp` `0x14bc26`… |
| E6 | **ARM-translation layer** `sub_28DC30` | `dl_iterate_phdr` scan for mapped `libhoudini.so`; `ro.dalvik.vm.native.bridge` ≠ "0"; `fopen` `/system/lib{,64}/libhoudini.so`; `ro.dalvik.vm.isa.arm=="x86"` / `ro.dalvik.vm.isa.arm64=="x86_64"` (imms `0x3878`/`0x5F363878`+`"64"`) | `"- Detected ARM Translation"` @ `0x163693`, `"...Property"` @ `0x14a1dc`, `"...Library"` @ `0x155189`, `"...Property (2)"` @ `0x1701c9` |

Emulator type enum (built by `sub_281740`): 0 Unknown, 1 **BlueStacks**, 2 **Nox**, 3 **MEmu**, 4 **LDPlayer**, 5 **Andy**, 6 **PhoenixOS**, 7 **Genymotion**, 8 **KoPlayer**, 9 **Droid4X** — stored in `dword_584E00`, exported to the server JSON as `emulator_type` / `is_emulator` (`sub_280E0C`, `sub_265DE0`, `sub_26CC80`). The game can also force it via `GPA_SetEmulatorType`.

| # | Check (addr) | Mechanism |
|---|---|---|
| M1 | **Metric watchdog** `sub_24280C` | Iterates registered "watch items"; `sub_24F9B8(...)==3` (threshold breached 3×) ⇒ logs `"GPA - detect abnormal"` and emits a core message to the game. Counters `AN/SC/IU/SM` (abnormal/… counts, `"%sAN %d SC %d IU %d SM %d"` @ `0x241cf0`). |
| M2 | **Per-thread CPU** `sub_279E78` | `opendir("/proc/self/task/")`; per TID reads `status` (name) + `stat` fields 14–17 (`utime+stime+cutime+cstime`) — thread-time telemetry used by the watchdog. |
| M3 | **Network stats** `sub_27DAA8` | `android.net.TrafficStats.getUidRxBytes/TxBytes` (JNI) with Uid parsed from `/proc/self/status` (token `"Uid:"` imm `0x3A646955`). |
| M4 | **Ping latency** `sub_2577D8` | `popen("<ping cmd>","r")`, regex `time=([0-9]+)\.?([0-9]+)?ms`, averaged (`GPA_AddTestPing` / `GPATestPing`). |
| M5 | **Memory/CPU info** `sub_27B98C`/`27BEBC`/`27C108`, `sub_2857E0`, `sub_28D290` | `/proc/self/status` VmRSS (`0x53526D56`=`"VmRS"`+`"SS:"`), VmSwap (`0x3A706177536D56`), `/proc/meminfo`, cpufreq sysfs (`/sys/devices/system/cpu/...`). |

**Explicitly absent (verified by string + import scan)**: no `ptrace` import (not even via `syscall` constants found), no `TracerPid`, no `/proc/self/maps` parsing, no `frida`/`xposed`/`magisk`/`supersu`/`busybox`/`substrate`/`riru`/`zygisk` strings, no APK-signature/CMS-digest check of the host app, no inline-hook/PLT-GOT integrity check, no `mprotect`-based self-modifying guards in GPA code, no self-checksum. VPN: no `tun0`/`ppp0` detection — `getifaddrs` results (MAC/IP) are collected as device fingerprint, and `isInternalNetwork` (private-session flag) is reported, but there is no VPN/proxy *block* logic.

## 4. String "obfuscation"

**There is none** — a major difference from the iOS iOSWrapper. All detection/reporting strings sit in cleartext `.rodata`. The only hardening is **comparison tokens compiled as immediates** so they don't appear as strings:

| Token | Immediate(s) | Where |
|---|---|---|
| `Uid:` | `0x3A646955` | `sub_27B98C`, `sub_27DAA8` |
| `VmRSS:` | `0x53526D56`, `0x3A5353` | `sub_27BEBC` |
| `VmSwap:` | `0x3A706177536D56` | `sub_27C174` |
| `nox` | `0x6E6F78` (`'n'`, `"ox"=0x6F6E`+`'x'`) | `sub_28D5DC`, `sub_28C2F0` |
| `hypervisor` | `0x7369767265707968`, `0x726F` | `sub_28D290` |
| `amd` / `intel` | `0x6D61`/`'d'`, `0x65646E69`/`'l'` | `sub_28D290` |
| `vboxsf` | `0x786F6276`, `0x6673` | `sub_28CFA4` |
| `x86` / `x86_64` | `0x3878`/`'6'`, `0x5F363878`/`0x3436` | `sub_28DA50`, `sub_28DC30` |

No XOR/AES string-decoder routine exists (checked: no per-byte decode loops feeding strcmp in the GPA code range).

## 5. Reporting pipeline

**Config ctor `sub_253624`** (sender @ singleton+3240):

- **Hardcoded HMAC key** (string `0x179706`, file off `0x179706`): `6adf24tswu2787wefdyeh312jxnnxcmjsw23e` (37 chars) — embedded in *every shipped client*.
- Endpoints (live selected by index `dword @ +632`, default dev table also present):
  - `https://sdk.gpa.ncsoft.com` :443 (live, `0x169d0e`)
  - `https://dev-gpa-sdk.ncp.ncsoft.com` :443 (dev, `0x1537cc`)
  - `dev-gpa-sdk-udp.ncp.ncsoft.com` :**61101** (UDP GDT, `0x15ea54`)
  - `https://stun.gpa.ncsoft.com/` (public IP, `0x17320f`), `https://intranet-gpa-stun.ncp.ncsoft.com/get_my_ip` (`0x1582ee`, sets `isInternalNetwork`/"Private Session On")
  - URL paths: `/authz/token`, `/tsunami.gpa/registries` (`0x14bba5`), `/tsunami.gpa/policies` (`0x161da3`), `/tsunami.gpa/screenshots/` (`0x154f96`)
  - Server table structs copied from `.data.rel.ro` `0x5363a0`/`0x536400` = {host ptr, port 443/61101}.

**Auth token (`sub_255718` → `sub_2572FC` → `sub_2565B8`)**:

```
msg     = "appName||sdkVersion||deviceId||deviceModel||npId||npLoginName||timestamp"
Authorization: GPA base64( hex( HMAC_SHA256( key="6adf24tswu2787wefdyeh312jxnnxcmjsw23e", msg ) ) )
```

(`sub_2572FC` = `HMAC_CTX_new/HMAC_Init_ex(EVP_sha256)/HMAC_Update/HMAC_Final` → lowercase-hex via iostream; `sub_2565B8` = OpenSSL `BIO_f_base64`.) POSTed `application/x-www-form-urlencoded` to `<host>:443/authz/token`.

**Payload** — device-environment JSON built by `sub_280E0C` (keys observed): `device_uuid`, `os_macaddress`, `device_ip`, `device_telecommunications`, `device_model/manufacturer/board`, `os_version/sdk_version/type/language/locale`, `cpu_architecture/core/clockrange_*`, `gpu_model/api/gles_version/vulkan_version/driver_version/gpu_max/min_clock` (read from `/sys/class/kgsl`, `/sys/class/misc/mali0`, `/sys/kernel/gpu`, devfreq), `memory_ram_total/rom_*`, `game_package/name/version/country_code`, `engine_name/version`, `plugin_version`, `np_id`, `np_login_name`, **`is_emulator`, `emulator_type`** — plus the `" - Detected ..."` issues list, metrics, and screenshots (`GPA_EnableScreenShot`, upload to `/tsunami.gpa/screenshots/`). Transport: HTTPS via statically-linked OpenSSL+libcurl (`Authorization: GPA …` header), plus a token-based **UDP** GDT channel (`sendto`) to the sdk-udp host:61101 for the environment/metrics stream (`sub_258634` = `SendDeviceEnvironment_GDT`).

**Server → client direction**: `/authz/token` returns a session token; `/tsunami.gpa/policies` fetches policy (metric thresholds, latency policy — "GPA - policy setup", "GPA - latency policy setting error"); detections/abnormal events are surfaced to the game via `GPA_GetCoreMessage` (policy engine decides sanctions).

**Local artifacts**: `/storage/emulated/0/GPA/Client.json` (`0x1796e2`), `debug.json` (`0x15b77f`), `debugOption.json` (`0x14d518`), `IntervalLog.csv` (`0x154f58`), `ClientError.txt` (`0x15ea03`) — debug/QA mode can be force-enabled ("GPA - has force apply debugging policy").

## 6. Anti-tamper / self-protection of this module

**None found.** No self-checksum/CRC over `.text`, no verification of its own file or `dl_iterate_phdr` entry, no `mprotect`/`mmap` self-modification in the GPA code, no anti-dump, no ptrace self-trace. The only self-reference is the SONAME string `libncgpa.so` (`0xb7615`) and the client-tag `_ncgpa_` (`0x1537b3`). Stack protector (`__stack_chk_fail`) is on. Protection of the module presumably relies on the Java layer / other NCSoft libraries.

## 7. Notable hardcoded artifacts (VA == file offset)

| VA / off | Item |
|---|---|
| `0x179706` | HMAC-SHA256 key `6adf24tswu2787wefdyeh312jxnnxcmjsw23e` |
| `0x169d0e` | `https://sdk.gpa.ncsoft.com` (live API) |
| `0x1537cc` | `https://dev-gpa-sdk.ncp.ncsoft.com` (dev API) |
| `0x15ea54` | `dev-gpa-sdk-udp.ncp.ncsoft.com` (UDP 61101) |
| `0x17320f` | `https://stun.gpa.ncsoft.com/` (public IP) |
| `0x1582ee` | `https://intranet-gpa-stun.ncp.ncsoft.com/get_my_ip` |
| `0x14bba5` / `0x161da3` / `0x154f96` | `/tsunami.gpa/registries` · `/policies` · `/screenshots/` |
| `0x5363a0` / `0x536400` | live/dev server tables {host, port} |
| `0x179823` | build path `/Users/gamedev/github/gpa-client/...` |
| `0x1567d7` | `Authorization: GPA ` header scheme |

## 8. Takeaways for bypass research

- The whole emulator-detection suite is **one-shot and stateless**: `sub_28E1FC` short-circuits once the issues vector is non-empty (`qword_584DE8 != qword_584DF0`), results are plain strings + an int. Feeding it a clean environment (or neutralizing `sub_28C2F0`/`28D5DC`/`28D290`/`28CFA4`/`28DA50`/`28DC30` — total ~6 KB of code) removes `is_emulator`/`emulator_type` from the report.
- `GPA_SetEmulatorType` lets the *game* override the detected type — the SDK trusts the caller for that field.
- The HMAC key is shipped in the client, so the token scheme is fully reproducible offline; HTTPS pinning would be the only real obstacle on the reporting path (not analyzed here — cert validation goes through the bundled OpenSSL/libcurl defaults; no pinned cert was observed in the GPA config).
