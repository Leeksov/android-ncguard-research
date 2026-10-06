#!/usr/bin/env python3
"""Class-name histogram per dex for triage."""
import os, sys, json, collections
from androguard.core.dex import DEX

DEXDIR = "/Users/leeksov/Desktop/researches/android-aion2-research/unpacked/dex"
OUT = "/Users/leeksov/Desktop/researches/android-aion2-research/analysis/hist"

os.makedirs(OUT, exist_ok=True)

for fn in sorted(os.listdir(DEXDIR)):
    if not fn.endswith(".bin"):
        continue
    path = os.path.join(DEXDIR, fn)
    name = fn.replace(".bin", "")
    try:
        d = DEX(open(path, "rb").read())
    except Exception as e:
        print(f"{name}: PARSE FAIL {e}", flush=True)
        continue
    classes = []
    for c in d.get_classes():
        # skip anonymous-ish; keep full descriptor
        classes.append(c.get_name())  # like Lcom/ncsoft/foo/Bar;
    top = collections.Counter()
    for cn in classes:
        p = cn[1:] if cn.startswith("L") else cn
        parts = p.split("/")
        if len(parts) >= 2:
            top["/".join(parts[:2])] += 1
        else:
            top[p] += 1
    total = len(classes)
    with open(os.path.join(OUT, name + ".txt"), "w") as f:
        f.write(f"# {name} classes={total}\n")
        for pkg, cnt in top.most_common(60):
            f.write(f"{cnt:6d}  {pkg}\n")
        f.write("\n# full class list\n")
        for cn in sorted(classes):
            f.write(cn + "\n")
    marker = {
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
    }
    print(f"{name}: {total} classes  " + " ".join(f"{k}={v}" for k, v in marker.items() if v), flush=True)
