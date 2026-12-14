# SPDX-License-Identifier: GPL-2.0-only
"""J50: only alter generated in-memory-owner fixture, never the Linux tree."""
from pathlib import Path
import re
import e48w as old
from basewitness import change
from link45 import HERE,match,check,digest
import json

variant=None
def b49():
    f=HERE/"b49_orig.c"
    match(f,"e403f8790f73b8f10704b2ea136f19184898f5fcf6297b92843fe01d896af58e")
    s=f.read_text()
    def extract(a,b):
        check(s.count(a)==s.count(b)==1,"ambiguous B49 selection")
        return s[s.index(a):s.index(b)]
    data=extract('enum { SIDE_A','static pthread_t creator;')
    data=change(data,'static const char guard[]="sentinel";','')
    data=change(data,'static const char missing_name[]="not-present";','')
    shim=extract('static int shadow_get','\n#endif\n\n/* Single synthetic owner')
    body=extract('struct ticket {','static void empty(void)')
    # All operations in the original single-owner proxy now require the FULL
    # original worker gate (not only the identity match of the pthread test).
    a='    if (!same_owner()) return -EPERM;'
    check(body.count(a)==3,'three original checks')
    body=body.replace(a,'    { int gate=r44_owner_check(); if (gate) return gate; }')
    body=change(body,'    void *h=held[t.slot].handle;', '    h=held[t.slot].handle;')
    body=change(body,'    int err=check_ticket(t);\n    if (err) return err;\n    h=',
                '    void *h;\n    int err=check_ticket(t);\n    if (err) return err;\n    h=')
    body=change(body,'    for (unsigned k=0;k<NSLOT;++k)', '    for (k=0;k<NSLOT;++k)')
    body=change(body,'    static const unsigned order', '    unsigned k;\n    static const unsigned order')
    body=change(body,'    const struct view *v=held+t.slot;', '    v=held+t.slot;')
    body=change(body,'    int err=check_ticket(t);\n    if (err) return err;\n    v=',
                '    unsigned long k;\n    const struct view *v;\n    int err=check_ticket(t);\n    if (err) return err;\n    v=')
    body=change(body,'    for (unsigned long k=0;k<len;k++)','    for (k=0;k<len;k++)')
    body=change(body,'        REQUIRE(v->p[off+k]==(unsigned char)(109*(off+k)+37));',
                '        if (READ_ONCE(v->p[off+k])!=(unsigned char)(109*(off+k)+37)) return -EIO;')
    body=change(body,'        REQUIRE(n_released<NSLOT);','        if (n_released>=NSLOT) return -EOVERFLOW;')
    body=body.replace('uint64_t','u64').replace('UINT64_MAX','(~0ULL)')
    core=data+'\n'+(HERE/'j50-backend.inc').read_text()+'\n'+shim+'\n'+body
    # Avoid identifier collisions without modifying E48 or any original headers.
    identifiers='bytes fixed_name sample records live inject_error got put attempts sample_size n_released release_trace keep_trace sample_get sample_put shadow_get shadow_put ticket view held sequence acquire check_ticket drop unwind inspect_span'.split()
    core=re.sub(r'\b('+'|'.join(identifiers)+r')\b',lambda m:'j50_'+m[0],core)
    check(not re.search(r'pthread|#include|REQUIRE\(|\bfki_\w*\(',core),'unexpected B49 import')
    return '/* SPDX-License-Identifier: GPL-2.0-only */\n'+core
def instrument(path,header,mode):
    if variant not in ('ok','missing','late','abort','consumer','e48'):
        raise ValueError('unknown isolated fixture')
    old.instrument(path,header,mode)
    p=path.parent/'owner-check.h'
    baseline=json.loads((HERE/'old-e48-builds.json').read_text())[mode]
    match(path,baseline['supervisor_source'])
    match(p,baseline['supervisor_header'])
    if variant=='e48': return
    check((mode=='stop')==(variant=='abort'),'mode mismatch')
    h=p.read_text()
    c=path.read_text()
    before=(c,h)
    flags={'missing':'#define J50_MISSING 1\n','late':'#define J50_LATE 1\n'}.get(variant,'')
    inc='#define J50_PRIVATE_VIRT 1\n'+flags+'#include "j50-local.h"\n'
    h=change(h,'#include "event48.h"\n','#include "event48.h"\n'+inc)
    h=change(h,'\te48_report();\n','\te48_report();\n\tj50_report();\n')
    oldcall='\tcancel = e48_begin();\n\te48_end();\n'
    newcall='\tcancel = j50_run();\n'
    c=change(c,oldcall,newcall)
    if mode=='stop':
        c=change(c,'\tea.controller = 2;','\tea.controller = 2;\n\tj50_wrong_controller();')
    reverse=c.replace(newcall,oldcall).replace('\n\tj50_wrong_controller();','')
    check((reverse,h.replace(inc,'').replace('\tj50_report();\n',''))==before,
          'non-reversible instrument change')
    # The header is local to this generated supervisor; the relative include
    # keeps the generated fragment out of the retained kernel and package.
    (path.parent/'j50-local.h').write_text((HERE/'j50.h').read_text().replace(
        '/* GENERATED_B49_HERE */',b49()))
    path.write_text(c)
    p.write_text(h)
