#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline Kconfig expression and parser regression tests. No board or emulation."""
from pathlib import Path
from struct import error as StructError
import json
import os
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parent))
from prepare33 import KCONF, D, check, sha, pin, write
from object33 import OPT, ON, OFF, CFG, checks_config
from dt33 import dtbs, verify_board, segments, readtree

PREREQ = 'ARCH_QCOM MACH_XIAOMI_SDM845 MACH_XIAOMI_E1N ARM64 ARM64_4K_PAGES ARM64_VA_BITS_39 SMP'.split()


def expression(k,conf,p):
    """Use the compiled vendor conf with only its dependencies factored out."""
    d=k/D
    pin(d/'Kconfig','896650609d62da93dfb6f205459ea792222500cb3e41d22f405385d045826bba')
    check((k/'drivers/Kconfig').read_text().endswith(KCONF),'outer Kconfig drift')
    # Intentionally a synthetic parent for fast negative expression tests.
    top='mainmenu "Dipper expression test only"\n'
    for flag in PREREQ:
        top+='\nconfig '+flag+'\n\tbool "'+flag+'"\n'
    (p/'Kconfig').write_text(top+KCONF)
    result={}
    for case in ('default','opt-in','disabled','as-module',*PREREQ):
        req=['CONFIG_'+flag+'=y' if case!=flag else '# CONFIG_'+flag+' is not set' for flag in PREREQ]
        if case!='default':
            req.append(OPT+'='+{'disabled':'n','as-module':'m'}.get(case,'y'))
        cfg=p/'.config'
        cfg.write_text('\n'.join(req)+'\n')
        env={**os.environ,'srctree':str(k), 'KCONFIG_CONFIG':str(cfg), 'ARCH':'arm64','SRCARCH':'arm64'}
        subprocess.run([conf,'--olddefconfig',p/'Kconfig'],cwd=p,env=env,check=True,
                       capture_output=True,timeout=10)
        data=cfg.read_bytes()
        check(ON in data.splitlines(True) if case=='opt-in' else ON not in data.splitlines(True),
              'Kconfig '+case)
        check((OPT+'=m').encode() not in data, 'unexpected module')
        if case in ('default','disabled','as-module'):
            check(OFF in data.splitlines(True), 'not disabled')
        result[case]='y' if ON in data else ('n' if OFF in data else 'invisible')
    return result


def rejection(fn, *a):
    try:
        fn(*a)
    except (ValueError, KeyError, StructError, UnicodeError):
        return True
    raise ValueError('unexpected validation success')


def test(k,conf,b,o):
    rec=dtbs(b,o)
    root=o/'arch/arm64/boot/dts/qcom'
    all_blobs=[(root/f).read_bytes() for f in rec['sha256']]
    original=b''.join(all_blobs)
    check(segments(original,rec)==list(rec['sha256']),'FDT order parser')
    good=(root/next(iter(rec['dipper']))).read_bytes()
    verify_board(good)
    stats={
        'short_header':rejection(readtree,good[:18]),
        'wrong_version':rejection(readtree,good[:20]+b'\0\0\0\x10'+good[24:]),
        'wrong_model':rejection(verify_board,good.replace(b'Dipper',b'XXXXXX')),
        'changed_maximum_speed':rejection(verify_board,good.replace(b'high-speed',b'full-speed')),
        'missing_pshold':rejection(verify_board,good.replace(b'qcom,pshold',b'qcom,nocode')),
        'missing_ramoops':rejection(verify_board,good.replace(b'ramoops',b'none123')),
        'missing_dtb':rejection(segments,b''.join(all_blobs[:-1]),rec),
        'duplicate_dtb':rejection(segments,original+good,rec),
        'wrong_dtb':rejection(segments,original[:-1]+bytes([original[-1]^1]),rec),
        'trailing_bytes':rejection(segments,original+b'xxx',rec)}
    with tempfile.TemporaryDirectory() as folder:
        p=Path(folder)
        checks=expression(k,conf,p)
        for state in CFG:
            cfg=b/'proof'/(state+'.config')
            checks_config(cfg,state)
            for other in set(CFG)-{state}:
                stats[state+'_reported_as_'+other]=rejection(checks_config,cfg,other)
    return {'isolated_kconfig_cases':checks,'rejected_metadata_inputs':sorted(stats)}


if __name__=='__main__':
    k,conf,b,o,out=map(lambda x: Path(x).resolve(),sys.argv[1:])
    record=test(k,conf,b,o)
    write(out,json.dumps(record,indent=2,sort_keys=True)+'\n')
    print('PASS %d isolated Kconfig cases; %d parser/config negative tests (no boots)'%
          (len(record['isolated_kconfig_cases']),len(record['rejected_metadata_inputs'])))
