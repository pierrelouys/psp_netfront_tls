#!/usr/bin/env python3
"""run.py htmlviewer_plugin.prx: check the search patch against the module
and test the search.txt parser (needs cc)."""
import os, subprocess, sys, tempfile
sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(here))
from prxlib import P

p = P(sys.argv[1])
assert p.name == 'htmlviewer_plugin_module', p.name
start = p.off(0)
with tempfile.TemporaryDirectory() as d:
    img, exe = os.path.join(d, 'img'), os.path.join(d, 'test')
    with open(img, 'wb') as f:
        f.write(p.d[start:start + 0x1F700])
    subprocess.run(['cc', '-Wall', '-Werror', '-fno-strict-aliasing', '-o', exe,
                    os.path.join(here, 'test.c')], check=True)
    sys.exit(subprocess.run([exe, img]).returncode)
