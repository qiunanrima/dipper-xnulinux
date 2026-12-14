#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Channel-zero event harness; generated in a private task directory."""
from hashlib import sha256
from pathlib import Path
import basewitness as w

def instrument(path,header,mode):
    if sha256(Path(w.__file__).read_bytes()).hexdigest()!='a49eb968d61e35900d6edcc13ac99a1793ab5a3529dce8ec14ddcf8397364bd6':
        raise ValueError('untrusted R45 witness')
    if mode not in ('observe','stop'):
        raise ValueError('unsupported fixture')
    w.instrument(path,header,mode)
    p=path.parent/'owner-check.h'
    h=p.read_text()
    c=path.read_text()
    source='#define E48_VIRT 1\n'
    if mode=='stop':
        source+='#define E48_STOP 1\n'
    source+='#include "event48.h"\n'
    at='static int __init r45_end(int rc)\n{\n'
    h=w.change(h,at,source+at+'\te48_report();\n')
    at='\tr45.owned++;\n'+(w.PAUSE if mode=='stop' else '')
    add='\tcancel = e48_begin();\n\te48_end();\n\tif (cancel)\n\t\tgoto done;\n'
    c=w.change(c,at,'\tr45.owned++;\n'+add+(w.PAUSE if mode=='stop' else ''))
    if mode=='stop':
        # Controller's challenge remains mandatory. Start its 250ms budget
        # at the actual event park, not at the old separate R45 rendezvous.
        c=w.change(c,w.CHALLENGE,w.CHALLENGE.replace('&r45_armed','&e48_armed')+
            '\tif (e48_wait(1,1,HZ,E_NOW) != -EPERM || e48_consume(1,1) != -EPERM)\n\t\tgoto stop;\n\tea.controller = 2;\n')
    p.write_text(h)
    path.write_text(c)
