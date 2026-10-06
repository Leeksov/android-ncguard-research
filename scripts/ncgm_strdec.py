#!/usr/bin/env python3
"""Emulate libncgm's string decryption (key expansion 0x8213C4 + CBC decrypt 0x822810)
using Unicorn. Key is the 32-byte blob at 0x1F3560||0x1F3900, IV 16 bytes at 0x1F4490."""
import sys
from unicorn import *
from unicorn.arm64_const import *

BIN = 'unpacked/libncgm.full.so'
data = open(BIN, 'rb').read()

KDF = 0x8213C4
DEC = 0x822810
KEY_ADDR = 0x1F3560        # 16 bytes, continued at 0x1F3900 (16 bytes)
IV_ADDR = 0x1F4490         # 16 bytes

STACK = 0x7F000000
STKSZ = 0x40000
TLS = 0x7F100000
CTX = 0x7F200000           # 0x400 bytes: 0x300 expanded key + 0x10 iv at +0x304
DST = 0x7F210000
SRC = 0x7F220000
KEYBUF = 0x7F230000
IVBUF = 0x7F230100

def make_uc():
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    # map whole file 1:1 at base 0, rounded up
    size = (len(data) + 0xFFFF) & ~0xFFFF
    uc.mem_map(0, size)
    uc.mem_write(0, data)
    uc.mem_map(STACK, STKSZ)
    uc.mem_map(TLS, 0x1000)
    uc.mem_write(TLS + 0x28, b'\x00' * 8)   # stack guard value = 0
    uc.mem_map(CTX, 0x1000)
    uc.mem_map(DST, 0x10000)
    uc.mem_map(SRC, 0x10000)
    uc.mem_map(KEYBUF, 0x1000)
    key = data[KEY_ADDR:KEY_ADDR+16] + data[0x1F3900:0x1F3910]
    uc.mem_write(KEYBUF, key)
    uc.mem_write(IVBUF, data[IV_ADDR:IV_ADDR+16])
    uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)
    return uc

def call(uc, addr, x0, x1, x2, x3=0, x4=0):
    sp = STACK + STKSZ - 0x8000
    uc.reg_write(UC_ARM64_REG_SP, sp)
    # return address: sentinel that we hook
    RET = 0x41414140
    if RET % 0x1000 == 0:
        pass
    uc.mem_write(sp, RET.to_bytes(8, 'little'))
    uc.reg_write(UC_ARM64_REG_LR, RET)
    uc.reg_write(UC_ARM64_REG_X0, x0)
    uc.reg_write(UC_ARM64_REG_X1, x1)
    uc.reg_write(UC_ARM64_REG_X2, x2)
    uc.reg_write(UC_ARM64_REG_X3, x3)
    uc.reg_write(UC_ARM64_REG_X4, x4)
    uc.emu_start(addr, RET, timeout=10_000_000)

def expand_key(uc):
    call(uc, KDF, KEYBUF, 0x20, CTX)
    return uc.mem_read(CTX, 0x300)

def decrypt_block_stream(uc, ct: bytes, iv: bytes) -> bytes:
    assert len(ct) % 16 == 0 and len(ct) > 0
    uc.mem_write(SRC, ct)
    uc.mem_write(CTX + 0x304, iv)
    call(uc, DEC, DST, SRC, len(ct), CTX + 0x304, CTX)  # x3=IV, x4=ctx
    return bytes(uc.mem_read(DST, len(ct)))

def main():
    uc = make_uc()
    # sanity: key expansion
    exp = expand_key(uc)
    print(f"expanded key[0:32] = {bytes(exp[:32]).hex()}", file=sys.stderr)

    # test vector: decrypt the JNI_OnLoad first string at 0x1F56E0, 32 bytes
    ct = bytes(data[0x1F56E0:0x1F56E0+32])
    iv = bytes(data[IV_ADDR:IV_ADDR+16])
    pt = decrypt_block_stream(uc, ct, iv)
    print("0x1F56E0:", pt)

if __name__ == '__main__':
    main()
