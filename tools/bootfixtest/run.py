#!/usr/bin/env python3
"""Run the CFW's two functions and our relocated copy, compare what they do.
usage: run.py boot_88F50000.bin   (64 KB of RAM from 0x88F50000)"""
import os, random, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE, COPY, SIGVAR, DECVAR = 0x88F50000, 0x88269000, 0x88268FF8, 0x88268FFC
ORIG_SIG, ORIG_DEC, DONE = 0x8801E824, 0x8801E83C, 0x88000000
BUF, OUT, SP = 0x89000000, 0x89100000, 0x89200000


def signed(v, bits=16):
    return v - (1 << bits) if v >> (bits - 1) else v


def run(mem, pc, args):
    r = [0] * 32
    r[4:8] = args
    r[29], r[31], hi = SP, DONE, 0
    writes, nxt = {}, pc + 4

    def lb(a):
        return mem.get(a, 0)

    def lw(a):
        return sum(lb(a + i) << (8 * i) for i in range(4))

    def st(a, v, n):
        for i in range(n):
            mem[a + i] = writes[a + i] = (v >> (8 * i)) & 255

    for _ in range(200000):
        if pc in (DONE, ORIG_SIG, ORIG_DEC):
            regs = [r[2]] if pc == DONE else r[4:8] + [r[31]]
            stack = range(SP - 64, SP)      # scratch, compared via registers
            return pc, regs, r[16:19], {a: v for a, v in writes.items() if a not in stack}
        w = lw(pc)
        op, rs, rt, rd = w >> 26, w >> 21 & 31, w >> 16 & 31, w >> 11 & 31
        imm, fn, after = w & 0xFFFF, w & 63, nxt + 4
        a = (r[rs] + signed(imm)) & 0xFFFFFFFF
        if w == 0:
            pass
        elif op == 0 and fn == 0x00:
            r[rd] = (r[rt] << (w >> 6 & 31)) & 0xFFFFFFFF
        elif op == 0 and fn == 0x08:
            after = r[rs]
        elif op == 0 and fn == 0x10:
            r[rd] = hi
        elif op == 0 and fn == 0x1B:
            hi = r[rs] % r[rt]
        elif op == 0 and fn == 0x21:
            r[rd] = (r[rs] + r[rt]) & 0xFFFFFFFF
        elif op == 0 and fn == 0x23:
            r[rd] = (r[rs] - r[rt]) & 0xFFFFFFFF
        elif op == 0 and fn == 0x25:
            r[rd] = r[rs] | r[rt]
        elif op == 0 and fn == 0x26:
            r[rd] = r[rs] ^ r[rt]
        elif op == 0 and fn == 0x2B:
            r[rd] = int(r[rs] < r[rt])
        elif op in (2, 3):
            if op == 3:
                r[31] = pc + 8
            after = (pc & 0xF0000000) | (w & 0x3FFFFFF) << 2
        elif op in (4, 5):
            if (r[rs] == r[rt]) == (op == 4):
                after = pc + 4 + signed(imm) * 4
        elif op == 9:
            r[rt] = a
        elif op == 11:
            r[rt] = int(r[rs] < (signed(imm) & 0xFFFFFFFF))
        elif op == 15:
            r[rt] = imm << 16
        elif op == 0x20:
            r[rt] = signed(lb(a), 8) & 0xFFFFFFFF
        elif op == 0x23:
            r[rt] = lw(a)
        elif op == 0x24:
            r[rt] = lb(a)
        elif op == 0x28:
            st(a, r[rt], 1)
        elif op == 0x2B:
            st(a, r[rt], 4)
        else:
            raise SystemExit('unknown instruction %08X at %08X' % (w, pc))
        r[0] = 0
        pc, nxt = nxt, after
    raise SystemExit('no return')


def put(mem, a, data):
    for i, b in enumerate(data):
        mem[a + i] = b


def main():
    boot = open(sys.argv[1], 'rb').read()
    with tempfile.TemporaryDirectory() as tmp:
        exe = os.path.join(tmp, 'build')
        subprocess.check_call(['cc', '-Wall', '-I', os.path.join(HERE, '../../common'),
                               os.path.join(HERE, 'build.c'), '-o', exe])
        copy = subprocess.run([exe, '%x' % COPY, '%x' % SIGVAR, '%x' % DECVAR],
                              input=boot, capture_output=True, check=True).stdout
    random.seed(1)
    seen = {}
    for n in range(600):
        dec = n & 1
        data = bytearray(random.getrandbits(8) for _ in range(0x300))
        if dec:
            if n % 6 != 1:
                data[0x130:0x134] = struct.pack('<I', 0xC6BA41D3)
            data[0xB0:0xB4] = struct.pack('<I', random.randrange(0, 0x180))
        elif n % 4 == 0:
            data[0xD4:0x104] = bytes(48)
        elif n % 4 == 2:
            data[0xD4:0x104] = bytes(48)
            data[0xD4 + random.randrange(48)] = 1
        args = [BUF, random.getrandbits(32), OUT, random.getrandbits(32)]
        results = []
        for base in (BASE, COPY):
            mem = {}
            if base == BASE:        # only the CFW run may see the CFW's memory
                put(mem, BASE, boot[:0x800])
            else:
                put(mem, COPY, copy)
                put(mem, SIGVAR, struct.pack('<II', ORIG_SIG, ORIG_DEC))
            put(mem, BUF, data)
            entry = base + (0x1A4 if dec else 0x54) - (0x54 if base == COPY else 0)
            end, regs, saved, writes = run(mem, entry, list(args))
            if regs and len(regs) == 5 and regs[4] != DONE:
                raise SystemExit('tail call lost the return address')
            results.append((end, regs, saved, writes))
        if results[0] != results[1]:
            raise SystemExit('case %d differs' % n)
        key = ('decrypt' if dec else 'sigcheck', '%08X' % results[0][0])
        seen[key] = seen.get(key, 0) + 1
    print('600 cases identical:', seen)


main()
