# NCGuard (NCGM) Java side — AION 2 Android (com.ncsoft.aion2)

Deep-dive into the NCGuard Java bridge, package `com.ncsoft.ncgm`, from the jadx
decompilation of the dumped runtime dexes. All paths below are relative to
`jadx_dex/` unless noted.

Sources of truth:
- `dex_1/sources/com/ncsoft/ncgm/` — the whole NCGM package (~65 classes, ~4.2k LOC). Fully read.
- `dex_23/sources/com/epicgames/unreal/GameActivity.java` — UE4 ↔ NCGuard JNI handoff.
- `dex_1/sources/com/ncsoft/android/mop/internal/EmulatorDetector.java` — MOP emulator detector.
- `dex_2/sources/corp/ncsoft/tempest/EmulatorDetector.java` — plaintext classic detector.
- `apk/base_apk/AndroidManifest.xml` — application class identity.
- Prior triage: [dex-analysis.md](dex-analysis.md).

Caveat that applies to everything below: **every meaningful string in `com.ncsoft.ncgm`
and in the NCGuard-relevant parts of dex_23 is routed through
`com.ncsoft.ncgp.NCGP.LoadS("<32 hex>")`**. `NCGP` is defined in the NCGP runtime dex
which was **not** in the memory dump (see triage). Plaintext is therefore not
recoverable statically; where a string's meaning is unambiguous from context (JSON
keys, method names, file paths) it is stated as inference; 32-hex IDs are given verbatim
so they can be resolved later with a live `LoadS` hook or the NCGP dex from the APK.

---

## 1. Class inventory of `com.ncsoft.ncgm`

Files in `dex_1/sources/com/ncsoft/ncgm/` (public API first, then obfuscated internals).

### Public / named API

| class | role |
|---|---|
| `INCGuard.java` | Public interface of the guard singleton. Methods: `forceReport(String)`, `getGameDataInterface()` → `IGameData`, `requestData(int)` → long, `requestString(int)` → String. |
| `InitiatorEx.java` | Entry point. `new InitiatorEx(Activity[, String key[, long sendHandler]])` → `initializeNCGuard` → `s0.f.a(activity, key)`. `static getNCGuardInterface()` returns the `INCGuard` (the `s0` singleton). Default key = `LoadS("9aebd5bf3a964d91b23329340323a75c")`, fallback if blank = `LoadS("ae636be54d164c90aa5669508c4f19e8")`. The 3-arg ctor additionally calls `NmClient.SetSendHandler(j)`. |
| `NmClient.java` | Native boundary. Static ctor `System.loadLibrary(LoadS("c0a29e619e35497a89d75de9f24213f2"))` (lib name encrypted), then `SetInstance(this)` + `SetJavaPolicyItem(NmJavaPolicyItem.getInstance(), getMacroSpecInstance(), getConditionInstance())`. Declares all natives (§2). Implements `GetDeviceData(int)` switch and Java-side helpers `changedStatus(int)`, `toastMessage(int)`. |
| `NmJavaPolicyItem.java` | Policy item + macro engine data model. Extends `b`. Fields (filled by reflection, see `SetStringMemberValue`): `subject`, `id`, `key`, `loginTriggers[]`, `macroListSize`, `MacroSpec[] macroList`. Inner `MacroSpec` (extends `b`): `tag`, `enable_condition`, `repeat_interval`, `o_max`, `r_max`, `p_max`, `t_max`, `s_max`, `quick`, `ex`, `delay`, `conditionListSize`, `MacroSpec.pattern_condition[] conditionList`. Inner `pattern_condition` (extends `b`): `name`, `detect_action`, `int[] condition_object`, `int[] condition_count`. Singletons via static block; `setLoginTrigger()` re-arms login triggers via `z0`. |
| `IGameData.java` | Interface the **game** (UE4 native via JNI glue) consumes: `addData`, `gameInteraction(byte[],int)`, `getData()`, `getLength()`, `has`, `i4(i×4)`, `i6(i×6)`, `i8(i×8)`, `q4(i×4)`, `receiveHandler(byte[],int)`, `setPolicyHandler(long)`. |
| `INativePolicy.java` | Package-private interface: `getPolicy()` / `getProperty()` → JSONObject. Held by `NmClient.a`, installed via `NmClient.setPolicyInterface` (caller not in dump — set up from native/NCGP side). |
| `PreDefinedField.java` | **Plaintext name dictionary** (not obfuscated — the single richest source of field/ID semantics). Key constants (verbatim): `_ACCOUNT_ID="ACCOUNT_ID"`, `_CHARACTER_ID`, `_GAME_ID`, `_GAME_VERSION`, `_LOGIN_TIME`, `_REGION_ID`, `_SERVER_ID`, `_SESSION_ID`, `_PACKAGE_NAME`, `_PACKAGE_SIGNATURE="hashed_package_signature"`, `_FORCE_REPORT_DESC="FORCE_DESC"`, `_ENABLE_FIRST_REPORT="enable_first_report"`, `_FEEDBACK_TAG_NATIVE_EXCEPTION="exception.native"`, `_GENERAL_FEEDBACK="Feedback"`, `_G_FEEDBACK_POLICY="validation_policy"`, `_NCGM_FEEDBACK="NCGM_FEEDBACK"`, `_POLICY_DOWNLOAD_FAILED="POLICY_UPDATE_FAILED"`, `_POLICY_LOAD_FAILED="policy_load_failed"`, `_POLICY_ID`, `_POLICY_KEY`, `_POLICY_SUBJECT`, `_PREFIX_DIR="prefixdir"`, `_PREFIX_FILE="prefix"`, `_PREFIX_PROFILE="profile"`, `_PROCESS_NAME`, `_REPORT_DIRECTORY="ncgm_report"`, `_REPORT_EXCEPTION_DATA="exception_data"`, `_REPORT_FEEDBACK_DATA="feedback_data"`, `_REPORT_REPORT_DATA="report_data"`, and integer codes — see §5. |
| `R.java` | Resources: `R.raw.bowmore = 0x7f0e0000`, `R.raw.policies = 0x7f0e0004`, `R.string.ncguard_version = 0x7f0f021e`. `bowmore`/`policies` are the AES-encrypted embedded policy/config raw files (§3). |
| `network/IS3Wrapper.java` | `downloadFile(String,File)`, `uploadData(String,byte[])`, `uploadFile(String,File)`, `setKeys(k1,k2,k3)` — S3 upload/download channel for reports. **No implementation in any dumped dex** → implementation lives in the missing NCGP runtime dex. |

### Obfuscated internals (all in `com/ncsoft/ncgm/`)

| class | role |
|---|---|
| `s0` | The `INCGuard` singleton impl (`public static final s0 f`). `a(Activity, String)` performs init: permission self-checks for two `LoadS` permission names (`488992bb…`, `1638bf5c…` — almost certainly `INTERNET`/`ACCESS_NETWORK_STATE`), sets default uncaught-exception handler (`l`), `y0.k.a(app, key)`, `NmClient.SetContext`, `NmClient.Initialize(key)`, starts `r0` thread, registers `p0` activity callbacks, `NmClient.PutData(4, …, …, activityClassName)`. `forceReport` spawns `o0`; `requestData`/`requestString` mapping in §5. |
| `y0` | Global hub (`public static final y0 k`). Holds: `n0 a` (device info), `Context b`, display JSON `c`, `h d` (IGameData impl), `w0 e` (data-change listener), `x0 f` (report enricher), `a1 g` (resource decryptor + login triggers), `c1 h` (report dir), `m0 i` (active macro engine). `a(Context,String)` bootstrap: decrypts raw resource (identifier `LoadS("2ab4847966dd4d68a39b5599bd0e08b4")`, type `LoadS("a8ba69f4bfd24548a021304574cf161f")` — i.e. a `raw` resource, `bowmore`), reads per-key JSON, `b1.a(context)`, creates `a1`/`c1`/`n0`, caches display JSON. `b()` = light report JSON; `a()` = full first-report JSON. Also `static String[] j` = 4 toast strings (3 encrypted + **plaintext** `"Action Required!\nSecurity Policy Violation Detected"`). |
| `r0` / `q0` | `HandlerThread` (name = `LoadS("39a05fcac8524186bdeb8797b87c2db9")`) + `Handler`. Debounces pause/resume: on message (what=1 resume/2 pause, arg1=expected importance) waits until `ActivityManager.getMyMemoryState().importance` matches, retries ≤3× at 1 s, then calls `NmClient.OnResume/OnPause(activity)`. |
| `p0` | `Application.ActivityLifecycleCallbacks` impl. `onActivityCreated/Started/Stopped` → `NmClient.OnCreate/OnStart/OnStop` when the activity class equals the registered one; `onActivityPaused/Resumed` → posts debounce messages to `r0`. **This is how NCGuard hooks the UE4 GameActivity lifecycle.** |
| `m0` | The **macro engine runtime** (495 LOC, 78 `LoadS` sites). Constructed with a `MacroSpec`; spawns 4 worker threads (`j0,i0,k0,l0`, one per tracker queue). Static `a(Context)` selects the active macro by matching `macroList[i].enable_condition` against `b(context)` (device profile string); `b(Context)` builds that profile string from display width/height/density JSON fields (keys `LoadS("784c6a93…")`-family) + `NmClient.GetLongData(50331649)` flag. `c(String)` = “pattern satisfied” reporter; `b(String)` = pattern-failed path with `notifyEvent(16777222/16777223)` mapping via `c0`; `a(m0)` elapsed/uptime clock with clock-jump self-defense (`PutData(4,"…","…","…")` + `y=true` on suspicious `elapsedRealtime`); `b(m0)` builds a **self-integrity JSON** (identityHashCodes of `m0`, `x`, `v`, `z`, `b0` plus `Method.isAccessible()` of 4 reflected macro methods — anti-hook/anti-tamper telemetry); `a(String)` builds the event JSON envelope (tag, name, device profile, timezone, per-tracker dumps, and the tamper flag `y`). |
| `x` | “Points” tracker (`o_max` capacity, `r_max`, `p_max` bounds). `a(i×6, timestamp)` records input events with `Point` dedup (SparseArray of points + counts), overflow → `m0.b(LoadS("57c804816fe94838b21bb7ece2cd5f20"))` (pattern fail); repeated point increments spawn `q` (condition checker). `b()` histogram JSON, `c()` event log JSON. |
| `v` | 4-int event ring buffer (cap `t_max`), fed by `i4`. Overflow → `m0.c(LoadS("e6de080d9d214044a348d1776b99c381"))`. |
| `z` | 8-int two-snapshot comparator (cap `s_max`), fed by `i8`; keeps `y[2]` last snapshots per key, when both present compares 7 fields — on **difference** stores both snapshots (detects value mutation, e.g. memory editing). |
| `b0` / `a0` | Quick/“house” tracker: fixed array of 40 `a0` slots, fed by `q4` (only ids 1..39 accepted); `a0` holds {timestamp, c,d,e} triple. |
| `c0` | Compiled `pattern_condition`: resolves `detect_action` against two encrypted action strings (`a57fc7f4…` / `cf14ee8d…` → internal codes 0/1/2; 1→`notifyEvent(16777222)`, 2→`notifyEvent(16777223)` in `m0.b`), builds `SparseIntArray condition_object→condition_count`. Special name `LoadS("5d0a2b530e874e219e76327cb09a840c")` is skipped by the checker `q`. |
| `o`, `s`, `p`, `q` | Runnable helpers: `o` = macro start (sleep `delay`, create `x`, optionally `v`/`z`/`b0` if `t_max`/`s_max`/`quick` set); `s` = macro restart after `repeat_interval`; `p` = re-arm `v`/`z` after interval depending on `t_max`/`s_max`; `q` = condition evaluator loop. |
| `j0`, `i0`, `k0`, `l0` | Queue-drain workers: `j0`←`i6` events→`x`; `i0`←`i4`→`v`; `k0`←`i8`→`z`; `l0`←`q4`→`b0`. Wait/notify on `m0` locks; on exception honor `MacroSpec.ex` (exception-report flag). |
| `h` | `IGameData` impl. Static JSONObject `a` (game data store) + `Vector c` of `g` listeners. `addData` writes store and notifies listeners (`w0`, `t`) async. `i4/i6/i8/q4` build a small JSON with encrypted keys + a type constant, call `NmClient.PutHouseData(json)` **and** enqueue into the corresponding `m0` tracker. `gameInteraction`→`NmClient.GameInteraction`; `receiveHandler`→`NmClient.ReceiveHandler`; `setPolicyHandler`→`NmClient.SetPluginPolicyHandler`. |
| `w0` | `g` listener — data-integrity watchdog. If changed key == `LoadS("83a2a7826bbf47878cd3ebf4cca25bab")` and old≠new → `notifyEvent(16777218)` (data tamper event) + remove key from login-trigger set; when the trigger set becomes empty → `notifyEvent(16777224)` + re-run `z0.a(...)`. Other keys: removes from trigger set; empty set → `notifyEvent(16777224)` + re-arm. |
| `t` | `g` listener — macro (re)start trigger. If key == `LoadS("f0613b3af5484c4eb19eaa2ad7368fed")`: value changed (or empty) → `m0.a(..., true)` (restart, kill existing trackers); else `m0.a(..., false)` (start). Registered into `h.c` by `m0`’s ctor via field `B`. |
| `a1` / `z0` | Embedded-resource decryptor + login-trigger manager. `a1.a(InputStream)` (282 LOC) implements the **resource decryption** (§4). `a1` also owns `z0` (`Set<String>` of pending login triggers). `z0.a(Context)` reads raw resource (identifier `LoadS("f79116bcfd9b413081fea0c35faaeda3")` — i.e. `R.raw.policies`), takes the `LoadS("431bb365112042e7bfac382a4824ca3f")` JSON array (fallback single entry `LoadS("34cd5584b09f449da384d111bdd87a4d")`), overridden by `NmJavaPolicyItem.loginTriggers` if the native side set them; `z0.a(String)` removes a fired trigger. |
| `c1` | Creates the report directory: `context.getDir(LoadS("af507fcf88354bcd8cc1c293865956ba"), 0)` (name encrypted; `PreDefinedField._REPORT_DIRECTORY` = `"ncgm_report"` is the plaintext analogue used by the native side). |
| `b1` | Report envelope builder. `a(Context)` snapshots package/process name, creates its dir, `new d1(context).a()`. `a(boolean)` builds report JSON: native device string (`GetStringData(33554435)`), package/process, `k.b()` (server time) / `k.a()` (local time), UUID, exception buffers `m.a(1)`/`m.a(2)`. |
| `d1` | Sensor enumerator: full `SensorManager.getSensorList(-1)` → JSONArray of name/vendor/version/type/range/resolution/power/minDelay (feeds the report — sensor profile is also an emulator fingerprint). |
| `n0` | Device-info collector. `a(boolean)` gathers: pid, `os.version` prop, `Build.PRODUCT/FINGERPRINT/ID/MODEL/TYPE/DEVICE/MANUFACTURER`, joined `SUPPORTED_ABIS`, SDK, BRAND, HOST, TAGS, HARDWARE, `Debug.isDebuggerConnected()` → plaintext `"true"`/`"false"` values (keys encrypted), debuggable flag (`ApplicationInfo.flags & 2`), locale, **hashed package signature** (SHA of `PackageInfo.signatures`, hex via `n.a`) and **hashed `Settings.System` string** (`LoadS("388b72c9…")` — likely `ANDROID_ID`), timezone; plus display metrics ints from `c.a(context)`. |
| `c` | Display metrics collector: per-display density/densityDpi/width/height/realMetrics/physical size/xdpi/ydpi/scaledDensity → JSONArray (`GetDeviceData(0x4000001)` source, §5). |
| `m` | Exception accumulator. `a(Exception)` records {message, date, stacktrace} into `c` (Java exceptions) unless debugger connected; `a(int)`/`b(int)` with 1=Java-exception buffer, 2=native/“other” buffer (`d`, filled by `l` uncaught handler). |
| `l` | `Thread.UncaughtExceptionHandler`: writes message/stack/cause/thread-stack into `m.d`, then chains to previous handler. |
| `i` / `j` / `k` | Server-time fetch: `i` HTTPS HEAD (URL `LoadS("6a68f27c5ab64905b5d97f50cab4da75")`, method `LoadS("23b534ea…")`="GET/HEAD") with custom `SSLSocketFactory j` (forces TLSv1/1.1/1.2 protocols — names `LoadS("b5237d09…")`/`LoadS("7ad0bfb3…")`); `k.b()` joins the thread (≤60.3 s) and formats `Date` header, fallback encrypted on failure; `k.a()` local time formatter. |
| `d` / `e` | JSON merge helpers: `e.a(base, overlay, prefix)` deep-puts with dotted prefix; `d.a(JSONObject)` extracts a 2-object subset (nested objects under encrypted keys `cd786ea6…`/`15386eaf…` — looks like policy property filtering for `u0` case 4). |
| `u0` / `t0` | Native→Java dispatch surface. `t0` empty marker interface; `u0 implements t0` with `String a(int, Object[])` cases: **0** = `y0.k.a(Context,String)` (init), **1** = `b1.a(bool)` (report envelope), **2** = device info JSON, **3** = game data JSON, **4** = policy property JSON (`d.b` filtered via `d.a`), **5** = `NmClient.PutData(4, k, v, extra)`. Never instantiated in the dumped dexes — wired from the native/NCGP side (companion to `NmClient.SetSendHandler(long)` / `SetInstance`). |
| `x0` | Report enricher (`d0`+`e0` marker impls). `a(JSONObject)` merges device info + event + game data + cached display JSON, adds report type constant, native strings, times, UUID, emulator string when flag set, sensor list. Used by `m0.c`/`m0.b` before `NmClient.OnEvent`. |
| `d0`, `e0`, `g`, `t0` | Marker interfaces (`d0`/`e0` report enricher slots, `t0` dispatcher slot, `g` = `a(key, newVal, oldVal)` listener). |
| `f`, `f0`, `g0`, `h0`, `u`, `w`, `y` | Immutable event tuples {4,6,8 ints + timestamp} with JSON/`toString` serializers (feeds the four trackers). |
| `o0` | `forceReport` worker: `h.addData(LoadS("3359f9b49fbb4bb99fc58eed71ced5ee") /* ≈ FORCE_DESC/“force” */, desc)` then `NmClient.notifyEvent(16777217)`. |
| `v0` | Toast runner (main looper) for `toastMessage`. |
| `a`, `n`, `b` | `a` = AES decryptor (`Cipher.getInstance(LoadS("c1405499…"))`, `SecretKeySpec` algo `LoadS("58b421c9…")`="AES", used by `a1`); `n` = hex encoder (hex alphabet from `LoadS("52912bab…")`); `b` = reflection base: `SetIntMemberValue`/`SetStringMemberValue` set declared fields by name — **this is how the native side populates `NmJavaPolicyItem` fields** (native holds field-name strings). |

There is no Java-side root/frida/tamper check anywhere in this package — Java does data
collection + macro policy execution; enforcement/scanning is native.

---

## 2. Native boundary (`NmClient`, `dex_1/sources/com/ncsoft/ncgm/NmClient.java`)

Library load: static block — `System.loadLibrary(NCGP.LoadS("c0a29e619e35497a89d75de9f24213f2"))`
(name encrypted; the UE4 layer loads the game lib and one more encrypted lib at
`dex_23/.../GameActivity.java:1703-1705`).

Declared natives (all `static`, signatures verbatim):

- `boolean Initialize(String key)` — called from `s0.a` with the policy key.
- `boolean SetContext(Context)` — Application context.
- `boolean SetInstance(NmClient)` / `boolean SetJavaPolicyItem(NmJavaPolicyItem, NmJavaPolicyItem.MacroSpec, NmJavaPolicyItem.MacroSpec.pattern_condition)` — registered in the `NmClient` ctor, i.e. the native side gets the policy singleton + two template instances used to allocate/reflect additional items.
- `int SetPluginPolicyHandler(long)` — game-registered native callback for policy pushes (wrapped by `IGameData.setPolicyHandler`).
- `void SetSendHandler(long)` — installed from `InitiatorEx(activity, key, long)`.
- Lifecycle: `boolean OnCreate/OnStart/OnResume/OnPause/OnStop/OnDestroy(Activity)` — driven by `p0`/`r0` lifecycle callbacks.
- Events: `boolean OnEvent(String, String)` (Java→native report; `m0` calls it with an encrypted event-type name `LoadS("56a62274…")` / `LoadS("f2f1290d…")` + JSON), `boolean NotifyEvent(int)` (wrapped by `notifyEvent`), `boolean PutData(int, String, String, String)` (used with code 4 for telemetry kv), `boolean PutHouseData(String)` (game input-event JSON), `int GameInteraction(byte[], int)`, `int ReceiveHandler(byte[], int)`.
- Data pulls: `long GetLongData(int)`, `String GetStringData(int)`, `String GetGameDataString()` (Java impl: `y0.k.d.getData().toString()`), and the Java-implemented **`String GetDeviceData(int)`** — the only non-native entry: a switch on `0x4000001..0x4000005` building device JSONs (§5).
- Misc: `void CStr(int)`, `int OStr(int,int)` — string-table management ( LoadS-style native string pool), presumably used by the native side when it needs plaintext strings.

Data flows:
- **Java → native**: policy key (`Initialize`), context, policy item singletons, game input events (`PutHouseData` JSON from `h.i4/i6/i8/q4`), game data blob (`GameInteraction`), forced-report descriptors (`forceReport` → `notifyEvent(0x1000001)`), event JSONs (`OnEvent`), telemetry kv (`PutData(4,…)`), activity handles (lifecycle natives).
- **Native → Java**: `NmJavaPolicyItem` fields populated reflectively via `b.SetStringMemberValue/SetIntMemberValue` (field names known to native), `changedStatus(int)` (macro index → `m0` activation, `NmClient.changedStatus`), `toastMessage(int)` (1..4 → `y0.j` toasts), `GetDeviceData(id)` (device JSONs on demand), `GetStringData/GetLongData` reads, calls into `u0` dispatch (via `SetSendHandler`-registered pointer), and `INativePolicy.getPolicy/getProperty` when `setPolicyInterface` is wired.
- **Game ↔ guard**: `IGameData` (impl `h`) is the game-facing surface; UE4/native gets it from `INCGuard.getGameDataInterface()`. `setPolicyHandler(long)` hands native a callback that receives policy updates.

---

## 3. `NmJavaPolicyItem` macro engine

### Where policies come from
Two embedded sources, both **AES-encrypted raw resources** decrypted by `a1.a(InputStream)`:

1. `R.raw.bowmore` (0x7f0e0000) — opened in `y0.a(Context,String)` via resource identifier `LoadS("2ab4847966dd4d68a39b5599bd0e08b4")`; parsed as a JSONObject keyed by the policy key (the `String key` passed to `InitiatorEx`), value object’s string (`LoadS("c46b88cc…")` field) feeds setup.
2. `R.raw.policies` (0x7f0e0004) — opened in `z0.a(Context)` (identifier `LoadS("f79116bcfd9b413081fea0c35faaeda3")`); contains the `loginTriggers` array (`LoadS("431bb365…")`) with a fallback default (`LoadS("34cd5584…")`). **Server-delivered values override the embedded ones**: if `NmJavaPolicyItem.loginTriggers` is non-empty (set by native from a server policy), it replaces the embedded list.

So: embedded policies in the APK (encrypted), overridable by server-side policy delivered
through the native side (which also owns `loginTriggers`, `macroList` etc. via reflection).

### Decryption format (`a1.a`, `a.java`)
- 160-byte embedded key blob; de-obfuscated by: odd indexes XOR 200 (`^ 0xC8`), even indexes (bit1 set) pairwise swap with the previous byte.
- `MessageDigest.getInstance(LoadS("15166a84…"))` and `LoadS("89531fe9…")` — two digests of the blob (contextually SHA-1 + SHA-256; the SHA-256 digest becomes the AES key, the other the IV — `new a().a(digest2, digest, in, out)` → `Cipher.init(DECRYPT_MODE, SecretKeySpec(digest2, "AES"), IvParameterSpec(digest))`, transformation `LoadS("c14054996b454a4dbcff2432af504561")`, algo `LoadS("58b421c90fba469aa66111b0ba96e748")`).
- Plaintext = payload ‖ 16-byte trailing MD5 (`LoadS("e0f7e8dc…")` over payload) — verified with `Arrays.equals`; charset `LoadS("fe63c0fd…")` (UTF-8).
- Decrypt failure → `NmClient.PutData(4, LoadS("77c916ff…"), LoadS("ee168847…"), LoadS("69b64700…"))` (failure telemetry).

### “Macro language”
Not a bytecode — a **declarative JSON policy** mapped 1:1 onto `NmJavaPolicyItem` fields
via reflection (field names are the JSON keys; `b.SetIntMemberValue` / `SetStringMemberValue` /
declared-field `set`). Semantics recovered from the engine (`m0`, `x`, `v`, `z`, `b0`, `o`, `q`):

- `NmJavaPolicyItem` (top): `subject`, `id`, `key`, `loginTriggers[]`, `macroList[]`.
- `MacroSpec` (one active macro at a time, selected by `enable_condition`):
  - `enable_condition` — matched by `m0.a(Context)` against the device profile string from `m0.b(Context)` (`"w<h>d"` built from display metrics + native flag `GetLongData(50331649)`; condition containing `LoadS("0dc8d310…")` switches to substring match of `LoadS("0021437f…")`, else exact compare). I.e. **device-profile-dependent policy selection** (tablet/phone/emulator tiers).
  - `o_max`/`r_max`/`p_max` — bounds for the points tracker `x` (event-log cap, unique-point cap, per-point count cap).
  - `t_max` — cap of the 4-int tracker `v` (`i4` feed).
  - `s_max` — cap of the 8-int two-snapshot comparator `z` (`i8` feed).
  - `quick` — if equal to `LoadS("015e8dd9…")`/`LoadS("f9be31ee…")`, arms the 40-slot `b0` quick tracker (`q4` feed) and includes its dump in reports.
  - `delay` — startup delay before trackers arm; `repeat_interval` — re-arm cadence (`p`/`s` runnables); `ex` — exception-report flag; `tag` — report tag.
  - `conditionList[]` of `pattern_condition`: `name` (pattern id), `detect_action` (two encrypted action values → codes 1/2 → native events 16777222/16777223), `condition_object[]`/`condition_count[]` (per-key thresholds evaluated by `q` against `x.a(key)` max repeat count).

### Runtime behavior
- Native calls `NmClient.changedStatus(idx)` → `m0.a(context)` picks the macro whose `enable_condition` matches this device → spawns `m0` (4 worker threads) with `x0` enricher slots; `m0.a(...,z)` (via `t` listener on game-data key `LoadS("f0613b3a…")`) starts/restarts trackers.
- Game (UE4) feeds events through `IGameData.i4/i6/i8/q4` → both `PutHouseData` (to native) and the Java trackers.
- Pattern satisfied → `m0.c(name)` → JSON via `x0.a` → `NmClient.OnEvent(type, json)` → native decides (toast via `toastMessage`, report, etc.). Pattern failed → `m0.b(name)` → `OnEvent(other type, json)` + `notifyEvent(16777222/23)` per `detect_action`.
- Report JSON envelope keys (encrypted, semantics inferred): macro `tag`, pattern `name`, device profile, timezone display/ID, per-tracker dumps (`v.b()`, `z.b()`, `x.b()/c()`, `b0.b()`), exception buffer `m0.a()`, clock-tamper flag.
- Example of engine-level self-defense: `m0.a(m0)` compares `elapsedRealtime` vs stored start; on inconsistency writes `PutData(4, …)` telemetry and sets `y`, after which reports carry the tamper flag (`a(String)` branches on `y` with `LoadS("7003ae95…")`/`LoadS("7137667a…")` values).

---

## 4. `NCGP.LoadS` usage in this dex

- **Mechanism**: `com.ncsoft.ncgp.NCGP.LoadS(String id)` — static string decryptor keyed by a 32-hex ID; `NCGP` class itself is **absent from all 29 dumps** (see triage) — it ships in the runtime-loaded NCGP dex. `apk/base_apk/AndroidManifest.xml` confirms the runtime owns the app lifecycle: `android:name="com.ncsoft.ncgp.NCGPApplication"` with `com.ncsoft.ncgp.NCGPAppComponentFactory`. **This is why `new InitiatorEx(...)` appears in none of the decompiled dexes — NCGPApplication (or the native lib via JNI) constructs it.**
- **Scale in ncgms**: 373 `LoadS` call sites across 43 of the 65 files. Hotspots: `m0.java` (78 — report/telemetry strings), `n0.java` (46 — device-info JSON keys), `h.java` (26 — game-event JSON keys), `y0.java` (18), `c.java` (18 — display JSON keys), `b1.java` (15), `x0.java` (10).
- **Patterns**:
  - *JSON key encryption*: every report/event/device JSON key is a `LoadS` id (`jSONObject.put(LoadS("…"), v)`), e.g. `m0` envelope keys, `n0` Build-field keys, `h` event keys, `x`/`v`/`z`/`b0` dump keys, `d1` sensor keys. Only a handful of values are plaintext (`Build.*`, sensor values, times).
  - *Algorithm names*: MessageDigest/Cipher/SSL algorithm names encrypted (`a1`, `a`, `n0.b` SHA for signature hash, `i`/`j` TLS).
  - *Resource/dir names*: raw resource identifiers and `context.getDir` names encrypted (`a1` ctor, `b1.a`, `c1` ctor).
  - *Semantic constants*: policy action strings (`c0.detect_action`), `quick` mode tokens, `enable_condition` operators, login-trigger key names, event-type names passed to `OnEvent` (`56a62274…`, `f2f1290d…`), the watched game-data keys (`83a2a782…` tamper key, `f0613b3a…` macro key).
  - *Method names for reflection*: `GameActivity` reaches NCGuard only through encrypted method names — `LoadS("3a958c3c29eb49c3a0607628615c565f")` on `InitiatorEx` (contextually `getNCGuardInterface`) and `LoadS("e3bad461429147eb846086d803e62308")` on `INCGuard` (contextually `requestString`).
  - *User-facing strings*: `y0.j` toasts — 3 encrypted locale variants + 1 plaintext English `"Action Required!\nSecurity Policy Violation Detected"`. `toastMessage(i)` indexes 1..4 (with a `4 > i-1` bounds check) on the main looper.
  - *Network*: server-time URL (`i`) and HTTP method encrypted.
  - *EmulatorDetector feed*: all indicator lists in `mop/internal/EmulatorDetector` are `LoadS` ids (§5) — the one place where LoadS feeds check names.
- **What it hides, by class** (representative, not exhaustive — 373 sites): native lib name (`NmClient` static block, id `c0a29e619e35497a89d75de9f24213f2`), default policy keys (`InitiatorEx`), permission names (`s0.a`), AES/Digest/TLS algorithm names, JSON key vocabulary of every report type, dir/resource names, event/macro/action semantics, toast texts, and the two reflective method names used by UE4.

---

## 5. IDs and enumerations

### `PreDefinedField` integer codes (plaintext, authoritative)

| constant | value | hex | usage found |
|---|---|---|---|
| `_DEVICE_DATA_0001..0005` | 67108865..67108869 | `0x4000001..5` | `NmClient.GetDeviceData(int)` switch — the Java device-info providers the native side pulls |
| `_DATA_CODE_0001..0003` | 33554433..33554435 | `0x2000001..3` | `GetStringData`/`GetLongData` string-data codes |
| `_DATA_CODE_0003/0004` | 50331649/50331650 | `0x3000001/2` | `GetLongData` codes |
| `_EVENT_0001..0008` | 16777217..16777224 | `0x1000001..8` | `notifyEvent` event codes |
| `_C_0001..0003` | 2/4/6 | — | counters |

### `INCGuard.requestData/requestString` (public IDs)

| ID | method | resolves to | meaning |
|---|---|---|---|
| 65537 (`0x10001`) | `requestData` | `NmClient.GetLongData(50331649)` | long flag — **1 = “emulator/emulated environment”** (drives the `"emulated"` suffix appended to the device profile string in `m0.b`, and gates inclusion of the emulator string in reports in `y0.a`/`x0.a`) |
| 65538 (`0x10002`) | `requestData` | `NmClient.GetLongData(50331650)` | second long status from native |
| 65538 (`0x10002`) | `requestString` | `NmClient.GetStringData(33554434)` | **emulator type string** — this is what `GameActivity.AndroidThunkJava_GetEmulatorType()` (dex_23:4153-4179) reflectively fetches and returns to UE4 C++ |
| other | both | `0`/`""` | default |

### `NmClient.GetDeviceData(int)` — Java-side providers (native pulls)

| ID | provider | content |
|---|---|---|
| 67108865 (`0x4000001`) | `c.a(context).getJSONObject(0)` | first display’s full metrics JSON (density, dpi, real/physical width/height, xdpi/ydpi — `c.java`) |
| 67108866 (`0x4000002`) | `y0.k.a()` | device info + game data + native string + package/process (`y0.b()`) |
| 67108867 (`0x4000003`) | `y0.k.b()` | device info + native string (`y0` light variant) |
| 67108868 (`0x4000004`) | `m.a(1)` | accumulated **Java exceptions** JSON (and clears) |
| 67108869 (`0x4000005`) | `m.a(2)` | accumulated **native/other exceptions** JSON (uncaught-handler buffer `m.d`, and clears) |

### `GetStringData` / `GetLongData` codes observed

| code | direction | context |
|---|---|---|
| 33554435 (`0x2000003`) | native→Java | “device/session descriptor” string embedded into every report (`b1.a`, `y0.a`, `x0.a`) |
| 33554434 (`0x2000002`) | native→Java | emulator-type string (`requestString(65538)`); included in reports only when `GetLongData(50331649)==1` |
| 33554433 (`0x2000001`) | — | `_DATA_CODE_0001` (not directly observed in decompiled call sites; symmetric with 33554434/35) |
| 50331649 (`0x3000001`) | native→Java | long flag read in `m0.b`, `y0.a`, `x0.a` — emulator/environment flag |
| 50331650 (`0x3000002`) | native→Java | long status read via `requestData(65538)` |

### `notifyEvent` codes observed

| code | source | meaning (inferred from context) |
|---|---|---|
| 16777217 (`0x1000001`) | `o0.run` (forceReport) | forced report with `FORCE_DESC` payload |
| 16777218 (`0x1000002`) | `w0.a` | **game-data tamper** — watched key value changed |
| 16777222 (`0x1000006`) | `m0.b` via `c0` (action code 1) | pattern-failed detect_action 1 |
| 16777223 (`0x1000007`) | `m0.b` via `c0` (action code 2) | pattern-failed detect_action 2 |
| 16777224 (`0x1000008`) | `w0` | login-trigger set exhausted → re-arm |
| 16777219..21, 24 | `_EVENT_0003..0005, 0008` defined | (16777224 observed; the rest reserved by `PreDefinedField`) |

### EmulatorDetector → native/game flow

1. `NcPlatformSdk.updateAndroidCheckEmulator()` (`dex_1/.../mop/NcPlatformSdk.java:298`) runs `EmulatorDetector.get(ctx).detect()` and stores the name via `NcPreference.putAndroidEmulatorName(...)` (SharedPreferences key `ncmop.android_emulator_name`, plaintext).
2. The stored name is sent to the **MOP server** inside every map/log request: `MapManager.getDefaultRequestParams` (`dex_1/.../mop/MapManager.java:158-206`) puts device fields (`android_version`, map device id, manufacturer/model, app version, country, store, referrer, user id, login type, user level/groups, account country) plus the emulator block: `strLoadS2` (= `is_emulator`-style key, id `24cda534…`) = encrypted true/false values (`8ce5504e…`/`8ecee34b…`) and `fb5977192b714b84bc1a5ef89b1469a6` (≈ `android_emulator_name`) = emulator name. Gate for MOP APIs: `NcUtil.checkAndroidEmulator` (`NcUtil.java:253`) — Validate + emulator name non-null.
3. Independently, the NCGuard **native** lib obtains the emulator type from Java through `GameActivity.AndroidThunkJava_GetEmulatorType()` → `InitiatorEx.getNCGuardInterface()` (reflective, encrypted method name) → `INCGuard.requestString(65538)` → `NmClient.GetStringData(33554434)`, and UE4 C++ consumes the returned string (returned `null` if `<2` chars; per-call reflective with 5 exception buckets logged).

---

## 6. Emulator detectors

### `com.ncsoft.android.mop.internal.EmulatorDetector` (dex_1, Kotlin, 518 LOC) — all indicators LoadS-encrypted

`detect()` cascade: `checkBasic()` → `checkPackageName()` → `checkSensor()` → `checkAdvanced()`; first hit wins. `EmulatorType` enum: BLUESTACKS/NOX/GENYMOTION/ANDY/LD/PEAK/UNKNOWN (display names encrypted).

- **checkBasic** — Build props:
  - `Build.MANUFACTURER` contains `LoadS("aa6912f5…")` → GENYMOTION.
  - goldfish-family marker `LoadS("5e9ecbfa…")` (plaintext analog in dex_2: `"goldfish"`) in lower-cased BOARD / BOOTLOADER / HARDWARE / PRODUCT / SERIAL → NOX path via `z`; actually `z` set when marker found → returns NOX if `zContains|z` … returns NOX when nox-marker; see code: `if (z3) return NOX` where z3 = genymotion|goldfish-ish marker.
  - FINGERPRINT starts with `LoadS("be7f0b53…")` (≈"generic"); MODEL contains `LoadS("8792dfdf…")` (≈"sdk") / `LoadS("0f9a738f…")` / `LoadS("e0a07dbe…")`; HARDWARE equals `LoadS("40492320…")` or `LoadS("b570dbd0…")` (≈"goldfish"/"vbox86"); PRODUCT equals one of 4 encrypted values (≈ sdk/google_sdk/sdk_x86/vbox86p); BRAND+DEVICE both start with generic-prefix → **UNKNOWN**.
- **checkPackageName** — launcher packages via `PackageManager.getLaunchIntentForPackage` + `queryIntentActivities`: map entries (encrypted package → type): `1c0c38fb…`→GENYMOTION, `4548173b…`→BLUESTACKS, `73b47f15…`/`c9326adc…`→NOX, `c956a587…`→BLUESTACKS, `b0693053…`→LD, `eb074558…`→PEAK. (dex_2 plaintext analogues: `com.google.android.launcher.layouts.genymotion`, `com.bluestacks`, `com.bignox.app`.)
- **checkSensor** — `SensorManager` default accelerometer (type 1); regex `vendor="(.*?)"` on `sensor.toString()`; EMULATOR_SENSOR_LIST: `269ab5c6…`→BLUESTACKS (≈ "bluestacks" vendor).
- **checkAdvanced**:
  - GENY_FILES (2 entries, ≈ `/dev/socket/genyd`, `/dev/socket/baseband_genyd`) → GENYMOTION.
  - ANDY_FILES (2, ≈ `fstab.andy`, `ueventd.andy.rc`) → ANDY.
  - NOX_FILES (3, ≈ `fstab.nox`, `init.nox.rc`, `ueventd.nox.rc`) → NOX.
  - `checkQEmuDrivers()` reads `/proc/tty/drivers` and `/proc/cpuinfo`, looks for QEMU_DRIVERS = {`LoadS("940ae87b…")` ≈ "goldfish"}.
  - PIPES (2, ≈ `/dev/socket/qemud`, `/dev/qemu_pipe`).
  - `checkIp()`: runs `/system/bin/netcfg` (ProcessBuilder, cwd `/system/bin`), requires INTERNET permission; flags any line containing `LoadS("bca2b756…")` (≈"10.0.2.15") together with one of `wlan0`/`tunl0`/`eth0` (`dc4ce6fb…`, `75604817…`, `b1341077…` / `7f24a347…`).
  - `checkQEmuProps()`: 16 (prop, seekValue) pairs read reflectively via `android.os.SystemProperties.get` (class name `LoadS("be6ba882…")`, method `LoadS("721ea48f…")`="get") — pair list mirrors dex_2 plaintext: `init.svc.qemud`, `init.svc.qemu-props`, `qemu.hw.mainkeys`, `qemu.sf.fake_camera`, `qemu.sf.lcd_density`, `ro.bootloader=unknown`, `ro.bootmode=unknown`, `ro.hardware=goldfish`, `ro.kernel.android.qemud`, `ro.kernel.qemu.gles`, `ro.kernel.qemu=1`, `ro.product.device=generic`, `ro.product.model=sdk`, `ro.product.name=sdk`, `ro.serialno`; **≥5 matches** (MIN_PROPERTIES_THRESHOLD) → QEMU.
  - X86_FILES (8, plaintext analogues: `ueventd.android_x86.rc`, `x86.prop`, `ueventd.ttVM_x86.rc`, `init.ttVM_x86.rc`, `fstab.ttVM_x86`, `fstab.vbox86`, `init.vbox86.rc`, `ueventd.vbox86.rc`).
  - any of (qemu-drivers | pipes | ip | qemuProps&&x86) → UNKNOWN.
- Telephony lists exist but are **unused** in dex_1’s code path: `ANDROID_EMULATOR_PHONE_NUMBERS` (16 entries), `ANDROID_EMULATOR_DEVICE_IDS` (3), `ANDROID_EMULATOR_IMSI_IDS` (1) — legacy, no telephony check is called by `detect()`.
- Result path: name → `NcPreference` → MOP server params (§5) + available to the game via NCGuard native (`requestString(65538)`).

### `corp.ncsoft.tempest.EmulatorDetector` (dex_2, 343 LOC, fully plaintext)

Classic detector (public `isEmulator(Context)`; builder-style options). Checks:
- `checkBasic`: FINGERPRINT startswith "generic"; MODEL contains google_sdk/droid4x/Emulator/"Android SDK built for x86"; MANUFACTURER contains Genymotion; HARDWARE goldfish/vbox86; PRODUCT sdk/google_sdk/sdk_x86/vbox86p; BOARD/BOOTLOADER/HARDWARE/PRODUCT/SERIAL contains "nox"; BRAND+DEVICE generic; PRODUCT google_sdk.
- `checkAdvanced`: `checkTelephony()` (READ_PHONE_STATE + `isTelephony` + telephony feature): line1 number in 16 `1555521…` numbers; deviceId in {`000000000000000`, `e21833235b6eef10`, `012345678912345`}; IMSI `310260000000000`; network operator name "android". Plus the same GENY/ANDY/NOX/QEMU-drivers/PIPES/IP(netcfg 10.0.2.15)/QEmuProps(≥5)+X86_FILES matrix as dex_1.
- `checkPackageName`: genymotion/bluestacks/bignox launchers.
- **Emulator-only: no root/frida/tamper checks.** No caller inside the dumped dexes (`isEmulator` has no Java call sites in dex_0/1/2/23 decompilation — consumed from elsewhere, likely the NCGP runtime or obfuscated dex_0 classes).

---

## 7. GameActivity / UE4 integration (dex_23)

- `GameActivity.java` (6 390 LOC) imports `com.ncsoft.ncgm.INCGuard` / `InitiatorEx` (line 120-121). Sole direct integration: **`AndroidThunkJava_GetEmulatorType()`** (lines 4153-4179) — reflectively `InitiatorEx.<enc>("getNCGuardInterface")` then `INCGuard.<enc>("requestString")(65538)`; returns the emulator type string to UE4 C++ (null on any reflective failure; each failure mode logs a distinct encrypted message). The UE4 C++ (native) side is the caller of this thunk — so the game engine itself consumes the Java detector result (likely forwards to NCGuard native + game telemetry).
- Native lib loading at `GameActivity.java:1703-1705`: `System.loadLibrary(LoadS("373f845a…"))` (UE4/game lib) and a second optional lib `LoadS("38e3c36e…")` wrapped in `UnsatisfiedLinkError` catch. NCGuard’s own lib is loaded earlier by `NmClient`’s static block (dex_1), which runs when `InitiatorEx` is constructed — by `com.ncsoft.ncgp.NCGPApplication` (manifest `android:name`) in the runtime dex, not by any class in these dumps.
- **Lifecycle hooking**: NCGuard does not subclass or patch GameActivity. `s0.a` registers `p0` (`Application.ActivityLifecycleCallbacks`) on the Application; `p0` forwards create/start/stop directly and pause/resume through the `r0` debounce thread (importance-gated, ≤3 retries, 1 s) into `NmClient.OnCreate/OnStart/OnResume/OnPause/OnStop/OnDestroy`. Guarded so only the originally registered activity class (GameActivity) is reported.
- `com/ncsoft/aion2` (dex_23): `DownloaderActivity` (OBB download UI/flow over the obfuscated Play-expansion-downloader lib `r1.*`; handles wifi/wait dialogs, CRC-verified OBB list via `a.java` C0002a entries {encrypted name, CRC}), `OBBDownloaderService` (foreground downloader service), `AlarmReceiver` (download retry alarms). **No NCGuard references** — downloader layer is independent of the guard; `GameActivity` launches it when OBBs are missing (`nativeOnInitialDownloadStarted/Completed` bridge the game with the downloader).
- Game data channel: the game’s C++ gets `INCGuard.getGameDataInterface()` (the `h` singleton) — either via the same reflective route or via NCGP wiring — and feeds macro events through `i4/i6/i8/q4`; policy updates flow back via `setPolicyHandler(long)` (native callback pointer registered with `NmClient.SetPluginPolicyHandler`).

---

## 8. Reporting channels (Java side)

- **Native-owned transport**: all actual report sending is native (events via `OnEvent`, forced reports via `notifyEvent(16777217)`; transport endpoints/Intents are not in Java). Java only *builds* the JSON.
- **S3 wrapper**: `ncgm/network/IS3Wrapper` (uploadData/uploadFile/downloadFile/setKeys) — implementation in the missing NCGP runtime dex; `PreDefinedField` documents the report taxonomy it carries: `_REPORT_DIRECTORY="ncgm_report"`, `_REPORT_REPORT_DATA/_REPORT_EXCEPTION_DATA/_REPORT_FEEDBACK_DATA`, `_IN_REPORT_*` fields (`log-id`, `file-id`, `log-type`, `log-version`, `log-date-client/server`, `meta_data`, `native_data`, `game_data`, `Flow`, `Balloons`), `_GENERAL_FEEDBACK="Feedback"`, `_NCGM_FEEDBACK`, `_G_FEEDBACK_POLICY="validation_policy"`, `_FEEDBACK_TAG_NATIVE_EXCEPTION="exception.native"`, `_POLICY_DOWNLOAD_FAILED="POLICY_UPDATE_FAILED"`, `_POLICY_LOAD_FAILED`, `_ENABLE_FIRST_REPORT`, `_PREFIX_DIR/_PREFIX_FILE/_PREFIX_PROFILE` (policy cache file naming: “prefixdir/prefix/profile”).
- **File drops (Java-created)**: `c1` ctor → `context.getDir(<enc>, 0)` (report dir); `a1` ctor → `context.getDir(<enc>, 0)` + a `.endsWith(<enc>)` sanity check on the path; `b1.a` → `context.getDir(<enc>, 0)`; i.e. 3 guard-owned directories whose names are LoadS-encrypted (plaintext likely `ncgm_report`/`prefixdir`-family per `PreDefinedField`). Policy cache files land there (native side, per `_PREFIX_*` names).
- **Server-time source**: `i`/`k` — HTTPS to encrypted URL with TLS-forcing socket factory (§1); used to timestamp reports (`log-date-server` analogue).
- **MOP-side channel (separate product)**: `MapManager` pushes emulator name + device params to NCSoft MOP map/log endpoints (§5) — this is the NCSoft platform SDK telemetry, distinct from NCGuard reporting.
- **Intents**: none emitted from `com.ncsoft.ncgm` (no `sendBroadcast`/`startService`). The only anti-cheat-relevant receivers/services are MOP/updater ones (`com.ncsoft.android.mop.*`, `corp.ncsoft.tinyupdater.NCTinyUpdaterForegroundService`) and the OBB downloader triad — none belong to NCGuard itself.

---

## 9. Notable engineering details

- **Marker-interface indirection**: `d0`/`e0`/`t0` are empty interfaces; `x0` (report enricher) and `u0` (native dispatcher) implement them. Native holds these object references and calls back through them — a JNI plugin pattern that makes static call-graph analysis from Java useless at the boundary.
- **Reflection-as-ABI**: the native side knows Java field names (`NmJavaPolicyItem` population via `b.Set*MemberValue` and `getDeclaredField`) and method names (encrypted `LoadS` ids resolved at runtime, e.g. `getNCGuardInterface`/`requestString` in GameActivity). Renaming/obfuscating Java therefore must stay in sync with native.
- **Debounced lifecycle**: `r0` waits for process importance to settle (arg1=100 foreground/400 background) before firing OnResume/OnPause — avoids reporting transient states.
- **Integrity self-checks in Java**: `m0.b(m0)` reports `identityHashCode` of tracker objects + `Method.isAccessible()` of 4 reflected methods (found via encrypted simple-name lookups); `m0.a(m0)` clocks `elapsedRealtime` jumps; `w0` watches game-data values for changes. All feed `OnEvent` — i.e. Java-side hook/tamper *signals*, with enforcement on the server/native side.
- **Dual emulator detectors**: MOP’s Kotlin detector (encrypted, server-reported, feeds game via NCGuard) and tempest’s plaintext classic detector (dex_2, unused in visible call sites). Different threat models: MOP one is telemetry-grade, feeding anti-cheat through `requestString(65538)`.
- **UncaughtExceptionHandler chaining** (`l`) preserves the previous handler (crash SDK) and records into the native-read buffer `m.d` — exceptions surface to the guard through `GetDeviceData(67108869)`.

## 10. Open items (need runtime/NCGP dex)

- Resolve `LoadS` plaintexts: hook `com.ncsoft.ncgp.NCGP.LoadS` live, or unpack the NCGP runtime dex (`com.ncsoft.ncgp.NCGPApplication`, `NCGPAppComponentFactory`, `IS3Wrapper` impl, `LoadS` impl) — present in the installed APK assets but not in the memory dump.
- Confirm the native lib name (`c0a29e619e35497a89d75de9f24213f2`) and the two GameActivity libs (`373f845a…`, `38e3c36e…`) once LoadS is recovered.
- Decrypt `R.raw.bowmore` / `R.raw.policies` with the recovered `a1.a` algorithm (SHA-1/SHA-256 of the embedded 160-byte deobfuscated blob → AES-CBC + MD5 trailer) to obtain the actual macro policies.
