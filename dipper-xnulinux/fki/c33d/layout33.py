#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare independently built -g and -g0 sections before final linking."""
from pathlib import Path
import json
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from object33 import D, check, sections, sha, write


def inspect(path):
    obj=path/D/'built-in.o'
    data,s=sections(obj)
    alloc={}; code={}
    for name,(_,hdr) in s.items():
        if not (hdr[2]&2):
            continue
        alloc[name]=hdr[5]
        if hdr[2]&4:
            code[name]=data[hdr[4]:hdr[4]+hdr[5]]
    return {'alloc':alloc,'sum':sum(alloc.values()),'hash':sha(obj),'bytes':len(data)},code


def compare(a,b):
    strict,x=inspect(a)
    compact,y=inspect(b)
    check(strict['alloc']==compact['alloc'] and set(x)==set(y),'unexpected section size or flags')
    check(strict['bytes']>compact['bytes'] and 0<compact['sum']<=compact['bytes'],'unexpected object size')
    diff={key:sum(i!=j for i,j in zip(x[key],y[key])) for key in sorted(x)}
    return {'strict':strict,'compact':compact,'different_instruction_bytes':diff,
            'notes':'ELF SHF_ALLOC totals before link; not resident-memory usage. Different instruction sequences is not a semantic equivalence proof.'}


if __name__=='__main__':
    strict,compact,out=map(Path,sys.argv[1:])
    info=compare(strict,compact)
    write(out,json.dumps(info,sort_keys=True,indent=2)+'\n')
    print('PASS allocation totals (object only):',info['strict']['sum'],
          'byte differences by executable section:',info['different_instruction_bytes'])
