#!/usr/bin/env python3
"""
NCPacker (libncgp.so) obfuscated-string decryptor.

libncgp.so encrypts its internal strings with a custom 128-bit block cipher
(32-byte key after a permutation+mask derivation, CBC mode, decrypts
backwards -- see sub_596328 key-derivation, sub_593E2C key schedule,
sub_596D58 block decrypt, sub_5978D4 CBC wrapper).

This script uses Unicorn to execute the binary's own routines:

    ctx  = sub_596328(key_blob, 32, ctx_out)      # key derivation + schedule
    pt   = sub_5978D4(out, in, len, iv, ctx)      # CBC decrypt

Static key material (all file offsets == vaddrs in the first LOAD segments):
    raw key blob : 0x15FF20 (32 bytes)
    second half  : 0x1601D0 (32 bytes)  (only first 16B used by caller path)
    CBC IV       : 0x160860 (16 bytes)
    mask table   : 0x1E540C (8 * 144 bytes, indexed by key bytes)

Usage:
    python3 ncgp_string_decrypt.py verify          # decrypt 2 known blobs
    python3 ncgp_string_decrypt.py scan            # scan whole .rodata for strings
    python3 ncgp_string_decrypt.py dec <off> [len] # decrypt one blob
"""
import sys
import lief
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
from unicorn.arm64_const import (UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_SP,
                                 UC_ARM64_REG_X0, UC_ARM64_REG_X1,
                                 UC_ARM64_REG_X2, UC_ARM64_REG_X3,
                                 UC_ARM64_REG_X4, UC_ARM64_REG_X30,
                                 UC_ARM64_REG_LR, UC_ARM64_REG_PC)
import unicorn.unicorn_const as uc

SO = "/Users/leeksov/Desktop/researches/android-aion2-research/apk/libs/libncgp.so"

KEY_OFF = 0x15FF20
KEY2_OFF = 0x1601D0
IV_OFF = 0x160860

FN_KDF = 0x596328   # sub_596328(rawkey, len, ctx)
FN_CBC = 0x5978D4   # sub_5978D4(out, in, len, iv, ctx)
FN_BLK_DEC = 0x596D58  # sub_596D58 block op (used by CBC wrapper)
FN_BLK_ENC = 0x5964B0  # sub_5964B0 likely counterpart block op

HEAP = 0x70000000
HEAP_SZ = 0x1000000
TLS = 0x60000000
RET_MAGIC = 0x0000DEAD0000DEAD


def build_uc():
    uc_ = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    bin_ = lief.parse(SO)
    for seg in bin_.segments:
        if seg.type != lief.ELF.Segment.TYPE.LOAD:
            continue
        va = seg.virtual_address
        data = bytes(seg.content)
        align = 0x1000
        base = va & ~(align - 1)
        pad_lo = va - base
        sz = ((pad_lo + len(data)) + align - 1) & ~(align - 1)
        uc_.mem_map(base, sz)
        if data:
            uc_.mem_write(va, data)
    uc_.mem_map(HEAP, HEAP_SZ)
    uc_.mem_map(TLS, 0x10000)
    uc_.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)
    return uc_


def call(uc_, fn, args):
    sp = HEAP + HEAP_SZ - 0x1000
    uc_.reg_write(UC_ARM64_REG_SP, sp)
    uc_.reg_write(UC_ARM64_REG_LR, RET_MAGIC)
    regs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
            UC_ARM64_REG_X3, UC_ARM64_REG_X4]
    for r, a in zip(regs, args):
        uc_.reg_write(r, a)
    uc_.emu_start(fn, RET_MAGIC, timeout=5 * 1000 * 1000)
    return uc_.reg_read(UC_ARM64_REG_X0)


def setup_ctx(uc_):
    keybuf = HEAP
    ctx = HEAP + 0x1000
    with open(SO, "rb") as f:
        f.seek(KEY_OFF)
        kb = f.read(16)      # xmmword_15FF20
        f.seek(KEY2_OFF)
        kb2 = f.read(16)     # xmmword_1601D0
    # runtime key = xmmword_15FF20 || xmmword_1601D0 (16 B from EACH site,
    # NOT 32 contiguous bytes at 0x15FF20)
    uc_.mem_write(keybuf, kb + kb2)
    # sub_596328(result=keyblob, a2=32, a3=ctx)
    call(uc_, FN_KDF, [keybuf, 32, ctx])
    return ctx


def cbc_decrypt(uc_, ctx, blob, iv_addr=None):
    inbuf = HEAP + 0x8000
    outbuf = HEAP + 0x40000
    n = len(blob)
    assert n >= 16 and n % 16 == 0
    uc_.mem_write(inbuf, blob)
    if iv_addr is None:
        iv = HEAP + 0x70000
        with open(SO, "rb") as f:
            f.seek(IV_OFF)
            uc_.mem_write(iv, f.read(16))
    else:
        iv = iv_addr
    call(uc_, FN_CBC, [outbuf, inbuf, n, iv, ctx])
    return bytes(uc_.mem_read(outbuf, n))


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "verify"
    uc_ = build_uc()

    with open(SO, "rb") as f:
        data = f.read()

    ctx = None
    if mode != "kdf":
        ctx = setup_ctx(uc_)
        print("ctx+0x300 =", hex(int.from_bytes(
            uc_.mem_read(ctx + 0x300, 4), "little")))

    if mode == "kdf":
        keybuf = HEAP
        ctx = HEAP + 0x1000
        with open(SO, "rb") as f:
            f.seek(KEY_OFF)
            uc_.mem_write(keybuf, f.read(32))
            f.seek(KEY2_OFF)
            uc_.mem_write(keybuf + 32, f.read(32))
        sp = HEAP + HEAP_SZ - 0x1000
        uc_.reg_write(UC_ARM64_REG_SP, sp)
        uc_.reg_write(UC_ARM64_REG_LR, RET_MAGIC)
        uc_.reg_write(UC_ARM64_REG_X0, keybuf)
        uc_.reg_write(UC_ARM64_REG_X1, 32)
        uc_.reg_write(UC_ARM64_REG_X2, ctx)
        pcs = []
        def hook(uc2, address, size, user):
            if address == 0x596488:
                print("at BL 596488: x1=", hex(uc2.reg_read(UC_ARM64_REG_X1)))
                print("emu derived key:", bytes(uc2.mem_read(uc2.reg_read(UC_ARM64_REG_X1), 32)).hex())
                print("py  derived key: 0b01a5831c468d45a68055bb0c4b03f35542ebfecbe1ebf0aeb01dd40f220dba")
                uc2.emu_stop()
            pcs.append(address)
            if len(pcs) > 20000:
                uc2.emu_stop()
        uc_.hook_add(uc.UC_HOOK_CODE, hook)
        uc_.emu_start(FN_KDF, RET_MAGIC, count=0x10000)
        print("trace:", " ".join(hex(p) for p in pcs))
    elif mode == "roundtrip":
        # validate emulation: enc then dec must roundtrip
        import os
        blk = os.urandom(16)
        buf1 = HEAP + 0x8000
        buf2 = HEAP + 0x40000
        buf3 = HEAP + 0x50000
        uc_.mem_write(buf1, blk)
        call(uc_, FN_BLK_ENC, [buf2, buf1, ctx])
        ct = bytes(uc_.mem_read(buf2, 16))
        print("blk     :", blk.hex())
        print("enc     :", ct.hex())
        call(uc_, FN_BLK_DEC, [buf3, buf2, ctx])
        print("dec(enc):", bytes(uc_.mem_read(buf3, 16)).hex())
        # and the other order
        call(uc_, FN_BLK_DEC, [buf2, buf1, ctx])
        ct2 = bytes(uc_.mem_read(buf2, 16))
        call(uc_, FN_BLK_ENC, [buf3, buf2, ctx])
        print("enc(dec):", bytes(uc_.mem_read(buf3, 16)).hex())
    elif mode == "tryboth":
        for fn, tag in ((FN_BLK_DEC, "596D58"), (FN_BLK_ENC, "5964B0")):
            for off in (0x160A60, 0x15FF30):
                inbuf = HEAP + 0x8000
                outbuf = HEAP + 0x40000
                uc_.mem_write(inbuf, data[off:off + 16])
                call(uc_, fn, [outbuf, inbuf, ctx])
                raw = bytes(uc_.mem_read(outbuf, 16))
                ivb = data[IV_OFF:IV_OFF + 16]
                x = bytes(a ^ b for a, b in zip(raw, ivb))
                print(tag, hex(off), "blk+iv:", x)
    elif mode == "verify":
        for off in (0x160A60, 0x15FF30):
            pt = cbc_decrypt(uc_, ctx, data[off:off + 16])
            print(hex(off), pt)
    elif mode == "dec":
        off = int(sys.argv[2], 16)
        n = int(sys.argv[3]) if len(sys.argv) > 3 else 16
        n = (n + 15) & ~15
        print(hex(off), cbc_decrypt(uc_, ctx, data[off:off + n]))
    elif mode == "scan":
        import re
        start, end = 0x15F000, 0x1E6C06
        printable = re.compile(rb"^[\x20-\x7e]{4,}")
        hits = []
        off = start
        while off + 16 <= end:
            blob = data[off:off + 16]
            try:
                pt = cbc_decrypt(uc_, ctx, blob)
            except Exception:
                off += 16
                continue
            m = printable.match(pt)
            if m and len(m.group(0)) >= 6:
                s = m.group(0)
                # try to extend over following blocks
                ext_off = off + 16
                full = bytearray(s)
                while ext_off + 16 <= end and len(full) < 128:
                    try:
                        nxt = cbc_decrypt(uc_, ctx, data[ext_off:ext_off + 16])
                    except Exception:
                        break
                    m2 = printable.match(nxt)
                    if not m2:
                        break
                    full += m2.group(0)
                    ext_off += 16
                hits.append((off, bytes(full)))
                print(hex(off), bytes(full))
            off += 16
        print("total hits:", len(hits), file=sys.stderr)


if __name__ == "__main__":
    main()
