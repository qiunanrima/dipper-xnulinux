#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check one unmodified ARM64 processor.c. Never link, launch or upload a target."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile

HELPER = '1b42afc57e8163582e1c0fcb9418f2a0f27a9ae999e918a5e6050c0519684573'
SOURCE = '45247c10581a8b895ac1311d2533ccff0c59fcd3af1b8917ff35d640c8de6e79'
MIG129 = {'89cd93c9551d91ee4b80b2d25c84accc5c515565bbce4d5e2f3f167aa3b6dac7',
          '8baae7cd7f029f585a055fdbad7f09f345ba6216607370e4de87e60e4d526916'}
UU = {'processor':(False,6,{'processor_start':3000,'processor_get_assignment':3005},
                   '38346be85c982b3338d8b010b97e64971fb3aba669fbb431889d229b5a75e545')}
KS = {'processor_set_server':(11,{'processor_set_statistics':4000,'processor_set_tasks_with_flavor':4010},
                              '7934cc399806414b573640a0d19e6181f8ec302a4c54fcdb736ee27869c4745f'),
      'mach_host_server':(35,{'host_info':200,'mach_zone_get_btlog_records':234},
                          'e685d45e52cd939ad552a4ef7bd18e9a0e1950e05e122cec3a7cd62f48bb1acd')}
# Number of named requests differs from the range of message IDs (reserved holes).
TABLES = {'processor':(6,'c9c2cbda3388d6c95aabd40039c80e5b2645ab4c2b334d36da231d0e482b1b14'),
          'processor_set_server':(6,'5a0d9164068fb26eceee0f2d0aab1e974a2c4c228ea619f8c6502b3654b66404'),
          'mach_host_server':(25,'cb2e4fef50e5c90ea2ee348eb15e42d31a2cb8e38c595d85167ac99c8f2d3e42')}
EXPORTS={'processor_bootstrap','processor_init','processor_info','processor_get_assignment',
         'processor_set_info','processor_set_statistics','processor_set_tasks_with_flavor'}
PROBE=b"""
#include <kern/processor.h>
typedef void (*boot_fn)(void);
typedef void (*init_fn)(processor_t, int, processor_set_t);
_Static_assert(__builtin_types_compatible_p(__typeof__(&processor_bootstrap), boot_fn), "boot");
_Static_assert(__builtin_types_compatible_p(__typeof__(&processor_init), init_fn), "init");
_Static_assert(sizeof(processor_t)==8 && sizeof(processor_set_t)==8 && sizeof(int)==4, "arm64");
"""

def verified(path):
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=HELPER:
        raise ValueError('helper identity')
    spec=importlib.util.spec_from_file_location('approved_provider',path)
    helper=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper

def prepare(g,src,work,cc,mig,exact):
    gen=work/'generated'
    mk=(gen/'osfmk/Makefile').read_text()
    rules=(src/'osfmk/mach/Makefile').read_text()
    g.check(mk.splitlines().count('processor.o: $(SOURCE_DIR)/osfmk/kern/processor.c')==1)
    for k in TABLES:
        sel='MIG_UUHDRS' if k in UU else 'MIG_KSHDRS'
        group=rules.split(sel+' =',1)[1].split('\n\n',1)[0]
        g.check(re.search(r'(?m)^\s*'+k+r'\.h\s',group))
    defs=re.findall(r'(?m)^export[ \t]+CONFIG_DEFINES[ \t]*=(.*)$',mk)
    g.check(len(defs)==1)
    vector=shlex.split(defs[0])
    g.check(g.sha(b''.join(k.encode()+b'\0' for k in vector))==g.CONFIG['osfmk'])
    g.check({'-DCONFIG_PMAP_PPL','-DCONFIG_KERNEL_INTEGRITY','-DCONFIG_SECURE_BSD_ROOT','-DDEVELOPMENT'}<=set(vector))
    g.check(g.sha((gen/'osfmk/meta_features.h').read_bytes())=='17f8534bc237b2c4016250fdbfc1b83ab30e2402880c6efa052b3b7978bea5c7')
    # Private module instance; restore both tables before doing anything else.
    saved=g.MIG_HEADERS,g.MIG_PROVIDER
    try:
        g.MIG_HEADERS,g.MIG_PROVIDER=UU,KS
        inc=g.generate_mig(src,work,cc,mig,vector,exact)
        g.more_mig(src,work,cc,mig,vector,exact)
    finally:
        g.MIG_HEADERS,g.MIG_PROVIDER=saved
    for k,(count,sha) in TABLES.items():
        raw=(inc/'mach'/(k+'.h')).read_bytes()
        rows=re.findall(rb'\{\s*"([a-zA-Z0-9_]+)"\s*,\s*([0-9]+)\s*\}',raw)
        g.check(len(rows)==len({n for n,i in rows})==len({i for n,i in rows})==count)
        g.check(all(b'__Request__'+n+b'_t' in raw for n,i in rows))
        g.check(g.sha(b''.join(n+b' '+i+b'\n' for n,i in sorted(rows)))==sha)
    g.emit('processor MIG','3/3 interfaces; 37/37 named requests')
    paths=[inc,work/'export',gen/'osfmk',gen/'pexpert',gen/'bsd',
           *(src/k for k in ('osfmk','pexpert','libkern','bsd','iokit','.','EXTERNAL_HEADERS','osfmk/libsa'))]
    return [*g.TARGET,*g.FLAGS,*('-I'+str(q) for q in paths),*vector,'-DMACH_KERNEL_PRIVATE=1',
            '-DMACH_KERNEL=1','-include',gen/'osfmk/meta_features.h']

def source(g,src,work,cc,flags):
    unit=src/'osfmk/kern/processor.c'
    g.check(g.sha(unit.read_bytes())==SOURCE)
    amended=g.layout_gate(src,work,cc,flags)
    left=g.run([cc,*flags,'-E','-P',unit],work).decode()
    right=g.run([cc,*amended,'-E','-P',unit],work).decode()
    g.pp_check(left,right)
    g.check(all(k in right for k in (*EXPORTS,'__builtin_xnu_types_compatible(',
                                    '__builtin_xnu_type_summary(','__builtin_xnu_type_signature(',
                                    'kalloc_type_var_impl','kfree_type_var_impl')))
    g.check(right.count('__kalloc_var,')==12)
    dep=g.run([cc,*amended,'-M','-MT','verified',unit],work).decode()
    g.check(all('/interfaces/mach/'+s+'.h' in dep for s in TABLES))
    g.check('/comparison/arm/pmap/pmap.h' in dep)
    g.run([cc,*amended,'-x','c','-fsyntax-only','-'],work,PROBE)
    g.emit('processor source','2/2 bootstrap prototypes; 12 typed variable sites; only two checked pmap identifiers differ')
    return unit,amended

def inspect(g,obj,table):
    defs,refs=g.object_sets(obj)
    txt=set(re.findall(r'(?m)^\s*[0-9a-fA-F]+[ \t]+T[ \t]+_(\S+)$',table))
    g.check(EXPORTS<=txt and all(('_'+k).encode() in defs for k in EXPORTS))
    g.check(b'_master_cpu' in defs and b'_processor_array' in defs and b'_pset_array' in defs)
    names=g.sections(obj)
    g.check(names.get(b'__text',0)>0 and names.get(b'__kalloc_var',0)>0)
    raw=obj.read_bytes()
    ncmd,total=struct.unpack_from('<II',raw,16)
    at,seen=32,0
    for _ in range(ncmd):
        typ,n=struct.unpack_from('<II',raw,at)
        if typ==0x19:
            for j in range(struct.unpack_from('<I',raw,at+64)[0]):
                item=at+72+80*j
                name,seg,_,size,off,_,rel,nrel=struct.unpack_from('<16s16sQQIIII',raw,item)
                if name.rstrip(b'\0')!=b'__kalloc_var': continue
                seen+=1
                g.check(seg.rstrip(b'\0')==b'__DATA_CONST' and 32+total<=off and off+size<=len(raw))
                g.check(nrel>=2 and 32+total<=rel and rel+8*nrel<=len(raw))
                slots=set()
                for k in range(nrel):
                    slot,info=struct.unpack_from('<II',raw,rel+8*k)
                    if info>>28==0 and (info>>25)&3==3 and not info&(1<<24):
                        g.check(slot+8<=size)
                        slots.add(slot)
                g.check(len(slots)>=2)
        at+=n
    g.check(seen==1 and b'site.task_t\0' in raw and b'site.thread_t\0' in raw)
    g.emit('processor Mach-O','7/7 exports; master_cpu and arrays; typed variable bytes=%d; refs=%d' %
           (names[b'__kalloc_var'],len(refs)))

def main():
    args=argparse.ArgumentParser(description=__doc__)
    mode=args.add_mutually_exclusive_group(required=True)
    mode.add_argument('--xcode',type=Path)
    mode.add_argument('--preflight-only',type=Path)
    args.add_argument('--xnu',required=True,type=Path)
    args.add_argument('--migcom',type=Path)
    args.add_argument('--provider',type=Path,default=Path(__file__).with_name('provider_gate.py'))
    a=args.parse_args()
    if bool(a.migcom)!=bool(a.preflight_only): args.error('--migcom is only for preflight')
    stage='verified helper'
    try:
        g=verified(a.provider)
        with tempfile.TemporaryDirectory(dir='/tmp',prefix='xnu-processor-') as d:
            work=Path(d).resolve()
            stage='toolchain'
            if a.xcode:
                cc=g.apple(a.xcode.resolve(strict=True))
                mig=g.apple_mig(cc)
                host,hflags=cc,g.macos_host_flags()
                for k,v in g.PROBES.items():
                    stage='compiler '+k
                    g.capability(k,v,cc,work)
                g.emit('processor toolchain','signed Apple Clang and MIG; 4/4 capabilities')
            else:
                host,hflags=shutil.which('cc'),()
                cc=a.preflight_only.resolve(strict=True)
                mig=a.migcom.resolve(strict=True)
                g.check(host and g.sha(mig.read_bytes()) in MIG129 and b'19.1.7' in g.run([cc,'--version']))
            src=a.xnu.resolve(strict=True)
            stage='pinned tree and configuration'
            g.verify_tree(src)
            g.prepare(src,work,host,hflags)
            stage='processor MIG'
            flags=prepare(g,src,work,cc,mig,bool(a.preflight_only))
            stage='processor source and layout'
            unit,amended=source(g,src,work,cc,flags)
            if a.preflight_only:
                result=subprocess.run([cc,*amended,'-Werror','-c',unit,'-o',work/'not-created.o'],
                                      capture_output=True,timeout=25,cwd=work)
                g.check(result.returncode==1 and not (work/'not-created.o').exists())
                g.check(all(("unknown builtin '"+k+"'").encode() in result.stderr for k in g.PROBES if k.startswith('__builtin_')))
                g.emit('processor preflight','PASS; Linux correctly rejected three missing builtins; Apple object NOT TESTED')
                return 0
            stage='processor Apple object'
            obj=work/'processor.o'
            g.run([cc,*amended,'-Werror=unknown-attributes','-Werror=ignored-attributes','-c',unit,'-o',obj],work)
            g.check(g.sha(unit.read_bytes())==SOURCE)
            stage='processor exports and allocation metadata'
            inspect(g,obj,g.run(['/usr/bin/xcrun','nm','-g',obj],work).decode())
            g.emit('processor compile only','PASS; no link, CPU entry, host or device')
        return 0
    except Exception as exc:
        print(stage+': FAIL ('+type(exc).__name__+')',flush=True)
        return 1

if __name__=='__main__':
    sys.dont_write_bytecode=True
    sys.exit(main())

