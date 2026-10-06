# Janus string obfuscation

NCSoft's Android protection code hides sensitive strings with a two-layer scheme we call
**Janus** (class `JanusString` in the NCPacker stub; the GPA client does not use it — its
strings are cleartext with immediates-only tokens).

## Container

```c
struct JanusString {
    uint8_t  seed;      // always 109 (0x6D), set in default ctor
    uint8_t  pad[7];
    std::pair<int, std::vector<uint8_t>> data;   // first = length, second = encoded bytes
};
```

Construction sites inline the encoded bytes as an immediate array, so each string is a
`std::vector` initializer followed by `JanusString::JanusString(vector)`.

## Algorithm

Recovered from `JanusString::GetDecodedString` → `Janus2Text` → `ROTString::rot`
(libUnreal.so stub, addresses in [function-map.md](function-map.md)):

```
key  = (seed + length) & 0xFF          // seed = 109
x[i] = enc[i] XOR key                  // single-byte XOR, constant for the whole string
out  = Caesar-ROT13(x)                 // letters only:
                                       //   a-z wrap within 0x61..0x7A
                                       //   A-Z wrap within 0x41..0x5A
                                       //   digits, '/', '_', '%' etc. pass through
```

ROT13 is an involution, so encode == decode. The shift constant is hardcoded in the
constructor: `ROTString::ROTString` (0x28340) stores `*(_BYTE *)this = 13` before copying
the string into the vector, so the effective transform is always ROT13 regardless of input.

## Reference decoder

[scripts/janus_decode.py](../scripts/janus_decode.py):

```bash
$ python3 scripts/janus_decode.py dec 89 24 21 21 41 23 6 2 15
len=9 key=0x76
'/app_ncgl'

$ python3 scripts/janus_decode.py hex cbc4ebe2f3ecf7cbf5e2f3ecf3e2e9dae7e4d5e0f7ebe2f7
len=24 key=0x85
'ANativeActivity_onCreate'
```

## Verified plaintext table (libUnreal.so)

| Encoded bytes | Key | Plaintext | Use site |
|---|---:|---|---|
| `03 0B 14 1E 08` | 0x72 | `dlsym` | `Init()` resolves dlsym into `g_dlsym` |
| `59 18 15 15 29 17 06 02 0F` | 0x76 | `/app_ncgl` | maps-search substring for the decrypted game image |
| `53 1F 19 1E 0C 53 1A 0E 05 0F 53 06 12 1F 1A` | 0x7C | `/proc/self/maps` | `GetContainingMappedModulePath` |
| `0A 08` | 0x6F | `rt` | fopen mode |
| 30 B @ file 0x18890 | 0x97 | `%zx-%zx %c%c%c%c %zx %s %zx %s` | maps line sscanf format |
| 24 B @ file 0x188AE + `0xF7E2EBF7E0D5E4E7` | 0x85 | `ANativeActivity_onCreate` | forwarded export name |

## Notes

- The same `JanusString`/`ROTString`/`StringWrapper` trio appears in other NCSoft Android
  binaries; any new sample can be mined by pattern-matching the ctor idiom
  (`u8 seed=109` store + `make_pair(size, vector)`).
- Per-string keying (length-dependent) means short strings have low-entropy keys, but the
  scheme's only purpose is casual string-hiding, not cryptographic protection.
