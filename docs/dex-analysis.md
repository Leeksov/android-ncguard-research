# AION 2 (Android) — Dumped DEX Triage

29 dex files (`dex\n039`) dumped from the running AION 2 (com.ncsoft.aion2) process memory.
Methodology: sha256 (`shasum -a 256`), class-def histograms via a custom minimal dex parser
(`../scripts/triage_hist2.py`, output in `analysis/hist/dex_N.txt` — androguard 4.1.4 chokes on
the `HIDDENAPI_CLASS_DATA_ITEM` of most of these dumps), jadx 1.5.5 decompilation into
`jadx_dex/dex_N/` for dex_0, 1, 2, 3, 4, 5, 7, 23.

## Key conclusion up front

- **Only 4 dexes are app code: dex_0, dex_1, dex_2, dex_23.** Everything else
  (dex_3..dex_14, dex_15..dex_22, dex_24..dex_28) is the **device's Android
  boot-classpath / framework jars** (framework, ICU, Conscrypt, BouncyCastle, okhttp,
  Xalan, health-connect, adservices, …) that were mapped into the process — dumped because
  the dumper swept every dex-looking page, not because the app ships them.
- **dex_4 and dex_6 are NOT byte-identical** but share an identical header (all table
  sizes equal, incl. class_defs_size = 8588) and are identical for the first 0x894 bytes.
  dex_6's body was overwritten in memory by runtime pointer/hook-like data (no identical
  4 KB page, no readable strings, class/type/string tables corrupted). Practical call:
  **dex_6 is a wrecked twin of dex_4 → treat as duplicate of dex_4** (use dex_4).
- **`com.ncsoft.ncgp.NCGP` (the string-decryption hub, `NCGP.LoadS(<32-hex-id>)`) is
  *referenced* by dex_1 and dex_23 but defined in NONE of the 29 dumps.** The NCGP runtime
  dex (NCGPDexLoader / GPA Java side / `LoadS` implementation) was not in memory at dump
  time (or wasn't captured). To reverse `LoadS`, recover the NCGP dex from the installed
  APK assets or hook it live; everything interesting in dex_1/dex_23 is string-encrypted
  through it.
- dex_1's `com/ncsoft/ncgpa` contains only `LowMemoryWatcher` — the full NCGPA package
  (DexLoader etc.) is likewise absent from the dump.

## Full triage table

| file | size (bytes) | sha256 (16) | classes | identity |
|---|---|---|---|---|
| dex_0.bin | 6,990,024 | c511642b144a0bed | 9718 | App SDK merge (Google Play services 3857 `com/google`, AppsFlyer 458, Glide/bumptech 545, Jetpack/Compose 1328 androidx, `com/gaa` global auth/IAP AIDL, zoomage) + obfuscated pkgs (A/, C/, p/, r/, … ~1.5k) |
| dex_1.bin | 5,513,448 | 97f41fc63c8970f7 | 4869 | **NCSoft Java layer** — `com/ncsoft/android/mop` (MOP platform: login, agreements, billing incl. Samsung IAP, OTP), `com/ncsoft/sdk` (2465), `com/ncsoft/nccr` (188, gson fork), **`com/ncsoft/ncgm` = NCGuard NCGM Java bridge**, `com/ncsoft/socket` (stomp), `com/ncsoft/arc`, crashreport, `com/ncsoft/ncgpa/LowMemoryWatcher` |
| dex_2.bin | 4,849,068 | 282b495d37ab36d1 | 3958 | App feature module — kotlinx.coroutines/serialization, **WebRTC (org/webrtc 454)**, Koin DI, **obfuscated okhttp3/okio/retrofit (C1, K1, W1, X1…, 487 classes)**, Samsung IAP AIDL, **`corp/ncsoft/tempest` (EmulatorDetector) + `corp/ncsoft/tinyupdater` (AionUpdater)** |
| dex_3.bin | 9,846,212 | 1def5a0a60806890 | 6489 | Android framework (`android.view/widget`, `com.android.internal`) — device boot classpath |
| dex_4.bin | 10,274,796 | 16989b7827ac9695 | 8588 | Android framework (`android.telephony`, `android.service`, `android.os`, `android.security`) — boot classpath |
| dex_5.bin | 8,949,268 | 80fdba8bf5479bfd | 6704 | Android framework (`android.media`, `android.hardware.radio`) — boot classpath |
| dex_6.bin | 10,274,796 | 577130cf53c1dd64 | 8588 (unreadable) | **Corrupted/overwritten twin of dex_4** (identical header + first 0x894 bytes; body = runtime pointer data) |
| dex_7.bin | 9,529,184 | 2c27d05f61da08d5 | 6517 | Android framework (`android.app`, `android.content`, `android.graphics`) — boot classpath |
| dex_8.bin | 2,943,700 | ca57085a57466178 | 1871 | Android framework ICU (`android.icu`, `com.android.i18n`) |
| dex_9.bin | 3,898,980 | dbbd75eb4b182217 | 2546 | Android framework (`com.android.internal.telephony`, IRadio HAL AIDL) |
| dex_10.bin | 1,162,204 | aa98e93aefe8e988 | 944 | Framework: `android.net.wifi` |
| dex_11.bin | 1,649,584 | c1cb8d0bfd1177aa | 1254 | Framework: `android.net.connectivity` |
| dex_12.bin | 765,752 | 3a95a47f87da082d | 732 | Framework: `android.media.internal` |
| dex_13.bin | 1,108,816 | 910aed1aa1a636a1 | 828 | Framework: `android.bluetooth` |
| dex_14.bin | 5,579,712 | 26f2a49dffe39e31 | 4053 | Core library: `java.*`, `sun.*`, `javax.crypto` (core-libart) |
| dex_15.bin | 700,172 | e53a3fb4bedad85c | 660 | Framework: `android.net.ipsec/eap`, `com.android.internal` |
| dex_16.bin | 598,160 | a742e18d0de04f97 | 382 | Framework: `com.android.ims` |
| dex_17.bin | 821,916 | cdeb45cfc57fb827 | 600 | Framework: JAIN SIP (`gov.nist`, `javax.sip`) |
| dex_18.bin | 1,192,504 | 72fa596bcafba7f2 | 679 | Framework: Xalan/XPath (`org.apache.*`) |
| dex_19.bin | 1,479,136 | bfa6f6e81b5f36c5 | 1189 | Framework: BouncyCastle (`com.android.org.bouncycastle`) |
| dex_20.bin | 1,362,288 | 5835d4fc85e40af6 | 1046 | Framework: `com.android.server`/`internal`, `com.google.android` (chromium) |
| dex_21.bin | 572,248 | f8446de0652007ec | 468 | Core: `javax/xml`, `dalvik.system`, `libcore.*` |
| dex_22.bin | 521,660 | 0b43f811dcfb0ebb | 593 | Framework: `android.health.connect` |
| **dex_23.bin** | 309,984 | 6378ffed15dd0b26 | 196 | **UE4 GameActivity layer** — `com/epicgames/unreal/*` (183) + **`com/ncsoft/aion2` (13: DownloaderActivity, OBBDownloaderService, AlarmReceiver)** |
| dex_24.bin | 401,556 | c725432d7e6084c8 | 413 | Framework: `android.net.nsd`, `android.nearby` |
| dex_25.bin | 466,672 | 51e9b229e1e536b9 | 347 | Framework: Conscrypt (`com.android.org.conscrypt`) |
| dex_26.bin | 405,312 | f6365c62b8b92ad4 | 241 | Framework: `com.android.okhttp` |
| dex_27.bin | 334,560 | c1a4b59ea8d2fc38 | 514 | Framework: `android.adservices` |
| dex_28.bin | 293,836 | f91d4bc0cffced6e | 108 | Framework: `com.android.i18n.phonenumbers`, tagsoup |

No sha256 duplicates among the 29 files.

Full sha256:
```
dex_0  c511642b144a0bed868838ba9364962216eae4ec427a8140677f49023d528241
dex_1  97f41fc63c8970f779bcb9198c13e6d15b0391e8345f3719244c85d938f2305f
dex_2  282b495d37ab36d1bd2c6be981813cb74bc456559025e5182379e8deab6f7b1f
dex_3  1def5a0a60806890d1a027a8ce8537843b82fe7bbde3f57c223e5151f0c4a77c
dex_4  16989b7827ac96954a1332ffd64e6fce8996d95e1da85b33076c0477064615dd
dex_5  80fdba8bf5479bfdc55da8721ee55f4889ea1cd3f6975a1fecf7ec5a2feb2d4a
dex_6  577130cf53c1dd64f056aa196e27be09ec765f3abbcb3f9b4a2e0f875a9ae3cc
dex_7  2c27d05f61da08d50d3eba24759ac1076846a81bcfeee82afdfa49a8affea18c
dex_8  ca57085a574661788d93d614a2fb4c8193e2a3bd11181fde7739e360cad3005f
dex_9  dbbd75eb4b182217b61cbc4214d2eda338c8263e19be39d44b04b58a4f77b81c
dex_10 aa98e93aefe8e988ac6b929b3b59404fca6b62c4724617975aad4bac29dceb7c
dex_11 c1cb8d0bfd1177aa7abad79af9e8cb5de7f39005a37bb8b29e23da3f4167acc5
dex_12 3a95a47f87da082da5cd87caac80569853a34988cdc4c2f19565245233af9ec6
dex_13 910aed1aa1a636a17790c6ff6e3bcd3acf8b162deead4da34b68002279f0a18e
dex_14 26f2a49dffe39e31bf24520d07802e1409526c0ebecf6426d447f8fa3101e9a0
dex_15 e53a3fb4bedad85ceedd41eb4500ceda0679a36125ca7091620e08a07ed09481
dex_16 a742e18d0de04f978854639de99301ca0667dd68a59951f4dea91b8dadf47f97
dex_17 cdeb45cfc57fb827a127ab1c85c3ab6021f419ca26aca2e6f3c0a61f310d63c9
dex_18 72fa596bcafba7f2558124f80e350f70a28eb2e32b95e7bbdb7decae60899954
dex_19 bfa6f6e81b5f36c50b06bd9db33398f111ee90a43c9f1c1088a6eaea386d67ca
dex_20 5835d4fc85e40af6c9824c5e043d8c50b6de5f4fdb45b9f9daf12635728313c9
dex_21 f8446de0652007eccd8ef142f772aba8df7c728d07b7f66319af5cf9ab1dc646
dex_22 0b43f811dcfb0ebb50d0b481d6d270b96c623e3eb942773a71f67c6f8461765f
dex_23 6378ffed15dd0b26a64116fc1b52a84a9a315960c889279ac3e7c518a41dd30a
dex_24 c725432d7e6084c8fc93473afd3cbf1ad533bd9c67ccec441c767f2944941d5
dex_25 51e9b229e1e536b932558ba7f14a8d6033879acfce32a0a79e93d3c2519203b4
dex_26 f6365c62b8b92ad4d9860f0c480e567cb5b9aeaaae21994f939bbe0b8d1e3d1b
dex_27 c1a4b59ea8d2fc38cccee7f0fb32521c8fb2116b3a01818467b7710c5bf86d25
dex_28 f91d4bc0cffced6e7e3f792f0803e6326d4f4f7580f053ceae948a3b8a0ac42b
```

## Where things live (answers to the specific questions)

- **`com/ncsoft/aion2`**: dex_23 only. `DownloaderActivity` (OBB download flow),
  `OBBDownloaderService`, `AlarmReceiver`, plus obfuscated helpers `a`.
- **`com/epicgames/unreal` GameActivity**: dex_23 (`GameActivity` + ~50 inner classes,
  `GameActivity$GameActivity$...`). Standard UE4 Android layer.
- **NCGuard (NCGM) Java side**: dex_1, package `com/ncsoft/ncgm`:
  - `INCGuard` — interface: `forceReport(String)`, `getGameDataInterface()`,
    `requestData(int)`, `requestString(int)`.
  - `InitiatorEx` — entry point: `new InitiatorEx(activity, key)` → `initializeNCGuard`
    → `s0.f.a(activity, key)` (obfuscated impl), `getNCGuardInterface()`.
  - `NmClient` — loads the native guard lib (`System.loadLibrary(NCGP.LoadS(...))`,
    name encrypted) and exposes natives: `Initialize`, `OnCreate/OnDestroy`,
    `GetDeviceData(int)` (policy IDs 0x4000001..0x4000005 → device-info JSONs),
    `GameInteraction(byte[], int)`, `NotifyEvent`.
  - `NmJavaPolicyItem` + `MacroSpec` (macro detection patterns with conditions).
- **NCGPDexLoader / GPA Java classes**: **NOT in the dump.** The only artifact is
  `com/ncsoft/ncgpa/LowMemoryWatcher` (dex_1) and the undefined-but-referenced
  `com.ncsoft.ncgp.NCGP` (static `LoadS(String)` string decryptor used pervasively by
  dex_1 and dex_23). The NCGP dex must be unpacked at runtime; it wasn't resident when
  the dump was taken.

## Java-side protections found

1. **`com.ncsoft.android.mop.internal.EmulatorDetector` (dex_1)** — Kotlin, all
   indicators `NCGP.LoadS`-encrypted. Detects BLUESTACKS / NOX / GENYMOTION / ANDY /
   LD / PEAK via: Build props (goldfish/nox/generic), emulator launcher packages,
   sensor vendor, files (`/dev/socket/qemud`, genyd, andy/nox fstab), QEMU drivers
   (`/proc/tty/drivers`), `ifconfig` 10.0.2.15, QEMU props (≥5 matches).
2. **`corp.ncsoft.tempest.EmulatorDetector` (dex_2)** — plaintext classic detector
   (checkBasic/Advanced, telephony IMSI/phone/device IDs, goldfish, genymotion/
   bluestacks/bignox packages). **Emulator-only — no root/frida checks in this class.**
3. **NCGuard NCGM bridge (dex_1)** — native anti-cheat loaded via `NmClient`; native
   side requests emulator type from Java: `GameActivity.AndroidThunkJava_GetEmulatorType()`
   reflectively calls `InitiatorEx.getNCGuardInterface()` → `INCGuard.requestString(65538)`
   (dex_23:4153). So the UE4 C++ side consumes the Java emulator detector result.
4. **`NcShieldDeviceTagManager` / `NcShieldDeviceTagConstants` (dex_1)** — NCShield
   device-tag/anti-fraud API client (create/update device tags, `NCSHIELD_DEVICE_TAG_*`
   errors). Server-assisted fraud scoring, not on-device blocking.
5. **frida/Xposed strings in dex_0** — belong to **AppsFlyer's own RASP**
   (`com.appsflyer.internal.AFf1iSDK`), not NCSoft.
6. **No Java-side root detection found** (`isRooted` hits in dex_2 are kotlin-stdlib
   `FilePathComponents`). Root/frida/tamper checks are expected in the NCGuard native
   lib, not in these dexes.

## Surprising / notable

- 25 of 29 dumps are the phone's boot-classpath jars — the memory dumper swept
  framework mappings. Only 4 dexes matter.
- All meaningful strings in dex_1 and dex_23 are routed through
  `NCGP.LoadS("…32-hex…")` — without the NCGP dex (or a live hook of `LoadS`)
  large parts of the Java layer stay unreadable even after decompilation.
- dex_2's third-party network stack (okhttp3/okio/retrofit) is obfuscated into
  single-letter packages (C1, K1, W1, X1…) while kotlinx/webrtc are not — indicates
  selective R8/obfuscation of NCSoft's own module.
- `GuardianManager` (dex_1) is **parental-consent/legal-guardian account API**
  (agree/policies/meetAgeLimit/sendEmail/verifyCode), not an anti-cheat guard.
- dex_6 shows a same-size dex can sit in memory with its body replaced by runtime
  pointer data — likely an overwritten second mapping; do not trust dump-size
  equality as evidence of duplication without hashing.

## What matters for NCGuard / cheat research

| priority | artifact | location |
|---|---|---|
| 1 | NCGuard NCGM Java bridge + policy engine glue | dex_1 `com/ncsoft/ncgm` (jadx_dex/dex_1) |
| 2 | UE4 ↔ NCGuard JNI handoff (emulator type, NCGuard init) | dex_23 `GameActivity`, `com/ncsoft/aion2` (jadx_dex/dex_23) |
| 3 | Emulator detection logic (Java side, both variants) | dex_1 `mop/internal/EmulatorDetector`, dex_2 `corp/ncsoft/tempest/EmulatorDetector` |
| 4 | NCShield device-tag fraud API | dex_1 `mop/NcShield*` |
| 5 | NCGP runtime (LoadS decryptor, DexLoader, GPA java) | **missing from dump** — pull from APK or hook live |
| — | MOP login/billing/OTP, AppsFlyer, WebRTC companion | dex_0/1/2 (background, low cheat relevance) |
