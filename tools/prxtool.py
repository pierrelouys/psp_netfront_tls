#!/usr/bin/env python3
"""Decrypted-PRX analysis (pspdecompiler crashes on NetFront and libwww).

  prxtool.py info    X.PRX              module name, segments, libraries
  prxtool.py imports X.PRX [lib]        NID, name, stub address
  prxtool.py exports X.PRX [lib]        NID, name, address
  prxtool.py dis     X.PRX              full disassembly, calls named (capstone, else llvm-objdump)
  prxtool.py users   DIR library        which modules in DIR import a library
"""
import glob, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from prxlib import P, nidmap


def disasm(p):
    """llvm-objdump style "addr: mnemonic ops" lines for the code segment."""
    try:
        import capstone as cs
    except ImportError:
        return subprocess.run(['llvm-objdump', '-d', '--no-show-raw-insn', '--triple=mipsel',
                               '--mcpu=mips2', p.path], capture_output=True, text=True,
                              check=True).stdout
    md = cs.Cs(cs.CS_ARCH_MIPS, cs.CS_MODE_MIPS32 + cs.CS_MODE_LITTLE_ENDIAN)
    _, off, va, _, fs = p.load[0][:5]
    out = []
    for i in range(0, fs - 3, 4):           # one word at a time: never stops early
        w = p.d[off + i:off + i + 4]
        ins = next(md.disasm(w, va + i), None)
        text = '%s %s' % (ins.mnemonic, ins.op_str) if ins else '.word 0x%08x' % int.from_bytes(w, 'little')
        out.append('%x: %s' % (va + i, text))
    return '\n'.join(out)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    cmd, path = sys.argv[1], sys.argv[2]
    lib = sys.argv[3] if len(sys.argv) > 3 else None
    N = nidmap()
    name = lambda l, x: N.get((l, x), '%s_%08X' % (l, x))
    if cmd == 'users':
        for f in sorted(glob.glob(os.path.join(path, '*'))):
            try:
                m = P(f)
            except Exception:
                continue
            for l, n, *_ in m.imp:
                if l == lib:
                    print('%-32s %d' % (os.path.basename(f), len(n)))
        return
    p = P(path)
    p.path = path
    if cmd == 'info':
        print(p.name)
        for t, o, va, pa, fs, ms, fl, al in p.load:
            print('  seg va=%#x filesz=%#x memsz=%#x flags=%d' % (va, fs, ms, fl))
        for l, n, *_ in p.imp:
            print('  import', l, len(n))
        for l, n, *_ in p.exp:
            print('  export', l, len(n))
    elif cmd == 'imports':
        for l, n, stubs, *_ in p.imp:
            if lib in (None, l):
                for x, a in zip(n, stubs):
                    print('%s %08X %s @%#x' % (l, x, name(l, x), a))
    elif cmd == 'exports':
        for l, n, vals, _ in p.exp:
            if lib in (None, l):
                for x, a in zip(n, vals):
                    print('%s %08X %s @%#x' % (l, x, name(l, x), a))
    elif cmd == 'dis':
        names = {a: name(l, x) for l, n, s, *_ in p.imp for x, a in zip(n, s)}
        for l, n, vals, _ in p.exp:
            for x, a in zip(n, vals):
                names.setdefault(a, 'EXP_' + name(l, x))
        out = disasm(p)
        for line in out.splitlines():
            m = re.match(r'\s*([0-9a-f]+):\s+(.*)', line)
            if not m:
                continue
            a = int(m[1], 16)
            s = m[2].replace('\t', ' ').split(' <')[0]
            j = re.match(r'(jal|j) 0x([0-9a-f]+)$|(jal|j) (\d+)$', s)
            if j:
                t = int(j[2], 16) if j[2] else int(j[4])
                s = '%s %s' % (j[1] or j[3], names.get(t, 'sub_%05x' % t))
            if a in names:
                print('\n<%s>:' % names[a])
            print('%05x: %s' % (a, s))
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()
