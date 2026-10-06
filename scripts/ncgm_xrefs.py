#!/usr/bin/env python3
"""Map pool string addresses -> functions referencing them (ADRP+add/ldr scan of .text).
Function names from decompilation banners; addresses without a banner get bl-target
names or 'sub_XXXX' from nearest known start.
Outputs analysis/ncgm_string_xrefs.json
"""
import re, json, sys
import capstone

data = open('unpacked/libncgm.full.so', 'rb').read()
TEXT_LO, TEXT_HI = 0x345860, 0x84598C
POOL_LO, POOL_HI = 0x1B0D9C, 0x26278C

# function starts from banners
funcs = {}
for line in open('analysis/libncgm_full_dec.c', errors='replace'):
    m = re.match(r'// ===== (\S+) @ (0x[0-9a-f]+) \((0x[0-9a-f]+) bytes\) =====', line)
    if m:
        funcs[int(m.group(2), 16)] = m.group(1)

# add bl targets
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
for ins in md.disasm(data[TEXT_LO:TEXT_HI], TEXT_LO):
    if ins.mnemonic == 'bl' and ins.op_str.startswith('#'):
        t = int(ins.op_str[1:], 16)
        if TEXT_LO <= t < TEXT_HI and t not in funcs:
            funcs[t] = f'sub_{t:X}'

starts = sorted(funcs)

def func_of(addr):
    import bisect
    i = bisect.bisect_right(starts, addr) - 1
    if i < 0:
        return None
    return funcs[starts[i]], starts[i]

md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
md.detail = True
R = capstone.arm64_const.ARM64_OP_REG
M = capstone.arm64_const.ARM64_OP_MEM
regs = {}
xrefs = {}   # pool_addr -> [(xref_addr, func_name)]
def iter_text():
    """Disassemble .text linearly, skipping 4 bytes whenever decoding stalls
    (inline jump tables / data)."""
    off = TEXT_LO
    while off < TEXT_HI:
        count = 0
        last_end = off
        for ins in md.disasm(data[off:TEXT_HI], off):
            yield ins
            count += 1
            last_end = ins.address + 4
            if last_end >= TEXT_HI:
                return
        off = last_end + 4 if count else off + 4

md2 = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
regs = {}
xrefs = {}   # pool_addr -> [(xref_addr, func_name)]
for ins in iter_text():
    if ins.mnemonic == 'adrp':
        regs[ins.reg_name(ins.operands[0].reg)] = ins.operands[1].imm
        continue
    tgt = None
    written = None
    if ins.mnemonic == 'add' and len(ins.operands) >= 3:
        base = ins.reg_name(ins.operands[1].reg)
        if base in regs:
            tgt = regs[base] + ins.operands[2].imm
        written = ins.reg_name(ins.operands[0].reg)
    elif ins.mnemonic in ('ldr', 'ldrsw') and len(ins.operands) >= 2 and ins.operands[1].type == M:
        mo = ins.operands[1].mem
        if ins.reg_name(mo.base) in regs and mo.disp:
            tgt = regs[ins.reg_name(mo.base)] + mo.disp
        written = ins.reg_name(ins.operands[0].reg)
    elif ins.mnemonic in ('str',) and len(ins.operands) >= 2 and ins.operands[1].type == M:
        mo = ins.operands[1].mem
        if ins.reg_name(mo.base) in regs and mo.disp:
            tgt = regs[ins.reg_name(mo.base)] + mo.disp
    if tgt is not None and POOL_LO <= tgt < POOL_HI:
        f = func_of(ins.address)
        xrefs.setdefault(tgt & ~0xF, []).append((ins.address, f[0] if f else '?'))
    if written and written in regs and ins.mnemonic != 'adrp':
        del regs[written]

json.dump({f'{k:#x}': v for k, v in xrefs.items()},
          open('analysis/ncgm_string_xrefs.json', 'w'), indent=0)
print(f'{len(xrefs)} pool addresses referenced from {len(set(f for v in xrefs.values() for _, f in v))} functions',
      file=sys.stderr)
