#!/usr/bin/env python3
"""run.py htmlviewer_ui.prx: check the patch words and execute the routine
for every dialog type in a MIPS emulator (needs: pip install unicorn)."""
import os, struct, subprocess, sys, tempfile
sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(here))
from prxlib import P
from unicorn import Uc, UC_ARCH_MIPS, UC_MODE_MIPS32, UC_MODE_LITTLE_ENDIAN, UC_HOOK_CODE
from unicorn.mips_const import *

TEXT, CAVE, STACK = 0x08800000, 0x09F00100, 0x09000000
with tempfile.TemporaryDirectory() as d:
    exe = os.path.join(d, 'dump')
    subprocess.run(['cc', '-Wall', '-Werror', '-o', exe, os.path.join(here, 'dump.c')], check=True)
    out = subprocess.run([exe, '%x' % CAVE, '%x' % TEXT], capture_output=True, text=True).stdout
rows = [l.split() for l in out.splitlines()]
cave = [int(r[1], 16) for r in rows if r[0] == 'C']
ui = P(sys.argv[1])
assert ui.name == 'sceHVUI_Module', ui.name
bad = 0
for _, off, word, reloc in (r for r in rows if r[0] == 'E'):
    off, word = int(off, 16), int(word, 16)
    want = 0x0C000000 | word >> 2 if int(reloc) else word    # jal at base 0
    if ui.u32(off) != want:
        print('MISMATCH at %#x: %08X != %08X' % (off, ui.u32(off), want))
        bad += 1

names = {TEXT + 0x5B6E4: 'reply', TEXT + 0x2CF84: 'lookup', TEXT + 0x2B1C0: 'done',
         TEXT + 0x29D80: 'back'}
for t in range(0, 0x13):
    u = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 + UC_MODE_LITTLE_ENDIAN)
    u.mem_map(TEXT, 0x60000)
    u.mem_map(STACK, 0x1000)
    u.mem_map(CAVE & ~0xFFF, 0x1000)
    u.mem_write(CAVE, struct.pack('<%dI' % len(cave), *cave))
    for a in names:                                     # each target: jr ra ; nop
        u.mem_write(a, struct.pack('<2I', 0x03E00008, 0))
    u.mem_write(STACK + 0x30, struct.pack('<I', t))
    u.mem_write(STACK + 0x664, struct.pack('<I', 0x1234))
    u.reg_write(UC_MIPS_REG_SP, STACK)
    seen = []

    def hook(u, addr, size, _):
        if addr in names:
            n = names[addr]
            a0, a1 = u.reg_read(UC_MIPS_REG_A0), u.reg_read(UC_MIPS_REG_A1)
            seen.append((n, a0, a1) if n == 'reply' else (n, a0) if n == 'lookup' else (n,))
            if n in ('done', 'back'):
                u.emu_stop()
    u.hook_add(UC_HOOK_CODE, hook)
    u.emu_start(CAVE, 0, count=200)
    count, last = struct.unpack('<2I', u.mem_read(CAVE + 4 * 18, 8))
    if 3 <= t <= 10:
        ok = seen == [('reply', t, 1), ('done',)] and (count, last) == (1, t) \
             and u.reg_read(UC_MIPS_REG_V1) == 0x1234
    else:
        ok = seen == [('lookup', t), ('back',)] and count == 0
    if not ok:
        print('FAIL type', t, seen, count, last)
        bad += 1
print('types 3..10 answer yes, others unchanged' if not bad else '%d problem(s)' % bad)
sys.exit(1 if bad else 0)
