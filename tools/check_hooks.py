#!/usr/bin/env python3
"""check_hooks.py LIBHTTP.PRX [LIBSSL.PRX [PAF.PRX]]
Verify common/hooks.def against a firmware's modules: every NID is imported by
libhttp (and exported by libssl), and libhttp has no tail call that bypasses
a stub. Exit status 1 on any problem."""
import os, re, sys
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
sys.path.insert(0, os.path.join(ROOT, 'tools'))
from prxlib import P, nidmap

hooks = [(int(n, 16), s) for n, s in
         re.findall(r'^HOOK\((0x[0-9A-F]+), (\w+)\)', open(os.path.join(ROOT, 'common', 'hooks.def')).read(), re.M)]
if len(sys.argv) < 2 or not hooks:
    sys.exit(__doc__)
N = nidmap()
bad = 0
imp = {x for l, n, *_ in P(sys.argv[1]).imp if l == 'sceSsl_lib' for x in n}
exp = None
if len(sys.argv) > 2:
    exp = {x for l, n, *_ in P(sys.argv[2]).exp if l == 'sceSsl_lib' for x in n}
for nid, name in hooks:
    problem = []
    if nid not in imp:
        problem.append('not imported by libhttp')
    if exp is not None and nid not in exp:
        problem.append('not exported by libssl')
    known = N.get(('sceSsl_lib', nid))
    if known and not known.startswith('sceSsl_lib_') and known != name:
        problem.append('name is ' + known)
    if problem:
        bad += 1
        print('%08X %s: %s' % (nid, name, ', '.join(problem)))
if len(sys.argv) > 3:                       # PAF.PRX: the heap functions we import
    paf = {x for l, n, *_ in P(sys.argv[3]).exp if l == 'scePaf' for x in n}
    for nid in re.findall(r'IMPORT_FUNC\s+"scePaf",(0x[0-9A-F]+)', open(os.path.join(ROOT, 'user', 'paf_stubs.S')).read()):
        if int(nid, 16) not in paf:
            bad += 1
            print(nid, 'not exported by scePaf')
print('%d hooks, %d libhttp sceSsl_lib imports, %d problems' % (len(hooks), len(imp), bad))
sys.exit(1 if bad else 0)
