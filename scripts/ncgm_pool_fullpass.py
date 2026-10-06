#!/usr/bin/env python3
"""Full-pool string recovery: walk every 16B block of the pool sequentially.
Chain IV continues a record; fixed IV (0x1F4490) starts one. Resync on failures.
Also allow UTF-8 high bytes in strings. Dumps analysis/ncgm_pool_all_strings.json.
"""
import sys, json
sys.path.insert(0, 'scripts')
from ncgm_strdec import make_uc, expand_key, call, DEC, DST, SRC, CTX, data, IV_ADDR

POOL_LO, POOL_HI = 0x1B0D9C, 0x26278C
IVV = bytes(data[IV_ADDR:IV_ADDR+16])

uc = make_uc()
expand_key(uc)

def dec_block(a, iv):
    uc.mem_write(SRC, bytes(data[a:a+16]))
    uc.mem_write(CTX + 0x304, iv)
    call(uc, DEC, DST, SRC, 16, CTX + 0x304, CTX)
    return bytes(uc.mem_read(DST, 16))

def is_text(bs):
    """whole block is text: printable ascii or utf-8 high bytes, NULs allowed at end"""
    seen_nul = False
    for b in bs:
        if b == 0:
            seen_nul = True
            continue
        if seen_nul:
            return False
        if b < 0x20 and b not in (0x09, 0x0a, 0x0d):
            return False
    return True

results = {}
a = POOL_LO & ~0xF
n = 0
in_record = False
while a < POOL_HI - 16:
    ct = bytes(data[a:a+16])
    if ct == b'\x00' * 16:
        in_record = False
        a += 16
        continue
    iv = bytes(data[a-16:a]) if in_record else IVV
    pt = dec_block(a, iv)
    if not is_text(pt):
        if in_record:
            in_record = False
            pt = dec_block(a, IVV)
            if not is_text(pt):
                a += 16
                continue
        else:
            a += 16
            continue
    results[a] = pt
    in_record = b'\x00' not in pt
    a += 16
    n += 1
    if n % 5000 == 0:
        print(f"{a:#x} {n}", file=sys.stderr)

# merge into records (close a record as soon as a NUL is seen)
records = []
cur_start, cur = None, b''
for a in sorted(results):
    pt = results[a]
    if cur_start is not None and (a != prev_a + 16 or b'\x00' in cur):
        records.append((cur_start, cur)); cur_start, cur = None, b''
    if cur_start is None:
        cur_start = a
    cur += pt
    prev_a = a
if cur_start is not None:
    records.append((cur_start, cur))

out = {}
for start, raw in records:
    s = raw.split(b'\x00')[0]
    try:
        out[f"{start:#x}"] = s.decode('utf-8')
    except UnicodeDecodeError:
        out[f"{start:#x}"] = s.decode('ascii', 'replace')
json.dump(out, open('analysis/ncgm_pool_all_strings.json', 'w'), indent=1, ensure_ascii=False)
print(f"{len(records)} records", file=sys.stderr)
