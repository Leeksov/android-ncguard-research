# libUnreal.so — NCPacker stub (trampoline) analysis

Binary: `apk/libs/libUnreal.so` (3,209,472 bytes, ARM64 ELF, **not stripped**, DWARF present)
IDA instance: `s7w7`. Role: small trampoline that forwards `ANativeActivity_onCreate` to the
real game binary after libncgp has decrypted/mapped it.

## Entry point

`ANativeActivity_onCreate` (0x27B30) — the only export Android calls:

1. `Init()` (0x25F40) — Janus-decodes 5 bytes {3,11,20,30,8} → `"dlsym"`, resolves it
   (`dlsym(NULL, "dlsym")`) and stores into `g_dlsym` std::function global (0x5A9C8 region).
2. `GetCurrentModuleName()` (0x27440, `dl_iterate_phdr`) → full path of libUnreal.so.
3. Janus-decodes 9 bytes {89,24,21,21,41,23,6,2,15} → `"/app_ncgl"`.
4. `GetContainingMappedModulePath(out, "/app_ncgl", ownPath)` (0x275A8):
   - Janus-decodes {83,31,25,30,12,83,26,14,5,15,83,6,18,31,26} → `"/proc/self/maps"`
   - Janus-decodes {10,8} → `"rt"`
   - Janus-decodes 30 bytes at file 0x18890 → sscanf format `"%zx-%zx %c%c%c%c %zx %s %zx %s"`
   - scans maps for an **r-x** line whose path contains BOTH `"/app_ncgl"` AND the own
     module name — i.e. the decrypted game image mapped by libncgp from a path like
     `.../app_ncgl/…/libUnreal.so` (exact layout TBD from libncgp.so research).
5. `Call_dlopen(path, 4)` — flag 4 = `RTLD_NOLOAD` (handle to the already-mapped image).
6. Janus-decodes 24 bytes (file 0x188AE + u64 `0xF7E2EBF7E0D5E4E7`) → `"ANativeActivity_onCreate"`,
   `dlsym`s it from that handle and calls it with the original 3 args.

The stub contains **no crypto and no payload filename** — decryption lives in libncgp.so.
A symbol sweep confirms it also has no self-protection of its own (no CRC/checksum,
mprotect, or ptrace references anywhere in its functions).

## Janus string obfuscation (used throughout NCSoft Android code)

`JanusString` = `{ u8 seed=109; pad[7]; pair<int, vector<u8>> }` (pair at +8: int = length).

Decode (`JanusString::GetDecodedString` 0x261C4 → `Janus2Text` 0x28098 → `ROTString::rot` 0x286C4):

```
key  = (109 + len) & 0xFF
x[i] = enc[i] XOR key          # single-byte XOR, constant per string
then Caesar-ROT13 on letters only (a-z, A-Z wrap independently; digits/symbols untouched)
```

ROT13 is self-inverse; direction is irrelevant. Verified decodes:

| bytes | plaintext |
|---|---|
| {3,11,20,30,8} | `dlsym` |
| {89,24,21,21,41,23,6,2,15} | `/app_ncgl` |
| {83,31,25,30,12,83,26,14,5,15,83,6,18,31,26} | `/proc/self/maps` |
| {10,8} | `rt` |
| 30B @ file 0x18890 | `%zx-%zx %c%c%c%c %zx %s %zx %s` |
| 24B @ file 0x188AE | `ANativeActivity_onCreate` |

Decoder one-liner (Python):

```python
def janus(data: bytes) -> str:
    k = (109 + len(data)) & 0xFF
    out = []
    for b in data:
        b ^= k
        if 0x61 <= b <= 0x7A:
            b = (b - 0x61 + 13) % 26 + 0x61   # rot13 lowercase
        elif 0x41 <= b <= 0x5A:
            b = (b - 0x41 + 13) % 26 + 0x41   # rot13 uppercase
        out.append(chr(b))
    return ''.join(out)
```

## Other functions

- `Call_dlopen` / `Call_fopen` / `Call_fgets` / `Call_strlen` / `Call_strstr` / `Call_memset` —
  indirection wrappers around libc (resolved via `g_dlsym` indirection? direct PLT calls).
- `StringWrapper`, `ROTString`, `JanusString` — the obfuscation helper trio.
- No `.init_array` work beyond standard C++ ctors; stub does nothing before `ANativeActivity_onCreate`
  is invoked by NativeActivity.

## Implications for unpacking

- The real game ELF (libUnreal_.so, 76MB) never exists decrypted on disk under its original
  name; libncgp maps it (likely after in-memory AES decrypt) and the path under which it
  appears in `/proc/self/maps` contains `"/app_ncgl"`.
- Static unpacker must be built against libncgp.so's decrypt routine (see libncgp_loader.md).
