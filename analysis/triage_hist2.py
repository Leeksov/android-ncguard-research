#!/usr/bin/env python3
"""Minimal dex class-def parser (no androguard) for triage histograms."""
import os, struct, collections

DEXDIR = "/Users/leeksov/Desktop/researches/android-aion2-research/unpacked/dex"
OUT = "/Users/leeksov/Desktop/researches/android-aion2-research/analysis/hist"
os.makedirs(OUT, exist_ok=True)

def uleb(b, off):
    r = 0; s = 0
    while True:
        x = b[off]; off += 1
        r |= (x & 0x7F) << s
        if not (x & 0x80): break
        s += 7
    return r, off

def read_string(b, off):
    # uleb utf16 length, then MUTF-8 bytes
    _, off = uleb(b, off)
    end = b.index(b"\x00", off)
    return b[off:end].decode("utf-8", "replace")

def parse(path):
    b = open(path, "rb").read()
    magic = b[:8]
    assert magic[:3] == b"dex", magic
    (string_ids_size, string_ids_off,
     type_ids_size, type_ids_off,
     proto_ids_size, proto_ids_off,
     field_ids_size, field_ids_off,
     method_ids_size, method_ids_off,
     class_defs_size, class_defs_off) = struct.unpack_from("<12I", b, 0x38)
    strings = []
    for i in range(string_ids_size):
        off, = struct.unpack_from("<I", b, string_ids_off + 4 * i)
        strings.append(read_string(b, off))
    # type_id -> descriptor
    types = []
    for i in range(type_ids_size):
        idx, = struct.unpack_from("<I", b, type_ids_off + 4 * i)
        types.append(strings[idx])
    classes = []
    for i in range(class_defs_size):
        class_idx, = struct.unpack_from("<I", b, class_defs_off + 32 * i)
        classes.append(types[class_idx])
    return classes, b[:8].hex(), struct.unpack_from("<I", b, 0x70)[0]  # checksum? actually file_size at 0x20; signature 0x1c..0x34; checksum 0x8

for fn in sorted(os.listdir(DEXDIR)):
    if not fn.endswith(".bin"):
        continue
    path = os.path.join(DEXDIR, fn)
    name = fn.replace(".bin", "")
    try:
        classes, magic, chk = parse(path)
    except Exception as e:
        print(f"{name}: PARSE FAIL {e}", flush=True)
        continue
    top2 = collections.Counter()
    top3 = collections.Counter()
    for cn in classes:
        p = cn[1:] if cn.startswith("L") else cn
        parts = p.split("/")
        if len(parts) >= 2:
            top2["/".join(parts[:2])] += 1
        if len(parts) >= 3:
            top3["/".join(parts[:3])] += 1
    with open(os.path.join(OUT, name + ".txt"), "w") as f:
        f.write(f"# {name} classes={len(classes)} magic={magic}\n")
        f.write("\n== top2 ==\n")
        for pkg, cnt in top2.most_common(40):
            f.write(f"{cnt:6d}  {pkg}\n")
        f.write("\n== top3 ==\n")
        for pkg, cnt in top3.most_common(40):
            f.write(f"{cnt:6d}  {pkg}\n")
        f.write("\n# full class list\n")
        for cn in sorted(classes):
            f.write(cn + "\n")
    markers = {
        "ncsoft": sum(1 for c in classes if "ncsoft" in c.lower()),
        "epicgames": sum(1 for c in classes if "epicgames" in c.lower()),
        "unreal": sum(1 for c in classes if "unreal" in c.lower()),
        "unity": sum(1 for c in classes if "unity" in c.lower()),
        "androidx": sum(1 for c in classes if "androidx" in c),
        "google": sum(1 for c in classes if "google" in c.lower()),
        "appsflyer": sum(1 for c in classes if "appsflyer" in c.lower()),
        "facebook": sum(1 for c in classes if "facebook" in c.lower()),
        "firebase": sum(1 for c in classes if "firebase" in c.lower()),
        "aion": sum(1 for c in classes if "aion" in c.lower()),
        "gpa": sum(1 for c in classes if "ncgpa" in c.lower() or "/gpa" in c.lower()),
        "loader": sum(1 for c in classes if "loader" in c.lower()),
    }
    print(f"{name}: {len(classes)} classes  " + " ".join(f"{k}={v}" for k, v in markers.items() if v), flush=True)
