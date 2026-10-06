#!/usr/bin/env python3
"""Bulk-decrypt libncgm string pool (see ncgm_strdec.py for crypto details).

Strategy: decrypt 256-byte chunks of the pool in one CBC pass with chaining IV
("chain" hypothesis). Any block that is not a record start decrypts correctly.
For blocks whose chain-decrypt is not printable, retry that single block with the
fixed record-start IV (0x1F4490). Keep printable results.
"""
import re, sys, json
sys.path.insert(0, 'scripts')
from ncgm_strdec import make_uc, expand_key, call, DEC, DST, SRC, CTX, data, IV_ADDR
import capstone

POOL_LO, POOL_HI = 0x1B0D9C, 0x26278C
TEXT_LO, TEXT_HI = 0x345860, 0x84598C
IVV = bytes(data[IV_ADDR:IV_ADDR+16])

def collect_refs_from_c():
    refs = set()
    txt = open('analysis/libncgm_full_dec.c', errors='replace').read()
    for m in re.finditer(r'\b(?:xmmword|loc|asc|unk|qword|dword|byte|word|off)_([0-9a-fA-F]{5,7})\b', txt):
        a = int(m.group(1), 16)
        if POOL_LO <= a < POOL_HI:
            refs.add(a & ~0xF)
    return refs

def collect_refs_from_adrp():
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    refs = set()
    regs = {}
    R = capstone.arm64_const.ARM64_OP_REG
    M = capstone.arm64_const.ARM64_OP_MEM
    for ins in md.disasm(data[TEXT_LO:TEXT_HI], TEXT_LO):
        if ins.mnemonic == 'adrp':
            regs[ins.reg_name(ins.operands[0].reg)] = ins.operands[1].imm
            continue
        if ins.mnemonic in ('add',) and len(ins.operands) >= 3 and ins.operands[2].type == R:
            base = ins.reg_name(ins.operands[1].reg)
            off = ins.operands[2].imm
            if ins.reg_name(ins.operands[0].reg) in regs:
                del regs[ins.reg_name(ins.operands[0].reg)]
            if base in regs:
                tgt = regs[base] + off
                if POOL_LO <= tgt < POOL_HI:
                    refs.add(tgt & ~0xF)
            continue
        if ins.mnemonic in ('ldr',) and len(ins.operands) >= 2 and ins.operands[1].type == M:
            mo = ins.operands[1].mem
            base = ins.reg_name(mo.base)
            tgt = regs.get(base, None)
            if tgt is not None and mo.disp:
                t2 = tgt + mo.disp
                if POOL_LO <= t2 < POOL_HI:
                    refs.add(t2 & ~0xF)
            if ins.reg_name(ins.operands[0].reg) in regs:
                del regs[ins.reg_name(ins.operands[0].reg)]
            continue
        # any other write invalidates
        if ins.operands and ins.operands[0].type == R:
            rn = ins.reg_name(ins.operands[0].reg)
            if rn in regs and not ins.mnemonic.startswith('st'):
                del regs[rn]
    return refs

def clean_core(bs):
    core = bs.split(b'\x00')[0]
    if len(core) >= 3 and all(0x20 <= c <= 0x7E for c in core):
        return core
    return None

def main():
    refs = sorted((collect_refs_from_c() | collect_refs_from_adrp()))
    refs = [a for a in refs if POOL_LO <= a < POOL_HI - 16]
    print(f"referenced pool blocks: {len(refs)}", file=sys.stderr)

    uc = make_uc()
    expand_key(uc)

    # group refs into 256B chunks
    chunks = {}
    for a in refs:
        chunks.setdefault(a & ~0xFF, []).append(a)

    out = {}
    n_fixed = 0

    def dec_block(a, iv):
        uc.mem_write(SRC, bytes(data[a:a + 16]))
        uc.mem_write(CTX + 0x304, iv)
        call(uc, DEC, DST, SRC, 16, CTX + 0x304, CTX)
        return bytes(uc.mem_read(DST, 16))

    for a in refs:
        ct = bytes(data[a:a + 16])
        if ct == b'\x00' * 16:
            continue
        # 1) continuation block: chain IV = previous ciphertext block
        bs = dec_block(a, bytes(data[a - 16:a]))
        core = clean_core(bs)
        tag = 'chain'
        if core is None:
            # 2) record start: fixed IV
            bs = dec_block(a, IVV)
            core = clean_core(bs)
            tag = 'fixed'
            n_fixed += 1
        if core is not None:
            out[a] = {'pt': core.decode('ascii', 'replace'), 'raw': bs.hex(), 'iv': tag}

    json.dump(out, open('analysis/ncgm_pool_strings.json', 'w'), indent=0)
    print(f"decrypted {len(out)} blocks ({n_fixed} via fixed IV) -> analysis/ncgm_pool_strings.json",
          file=sys.stderr)

if __name__ == '__main__':
    main()
