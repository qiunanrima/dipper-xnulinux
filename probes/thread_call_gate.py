#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""One signed Apple toolchain, one unmodified XNU 8796 thread_call.c translation unit; no link or launch."""
import argparse
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess as sp
import sys
import tempfile

HELPER = '1b42afc57e8163582e1c0fcb9418f2a0f27a9ae999e918a5e6050c0519684573'
SOURCE = '2feae001263bb94c5e0aafded80ff51224743a3947d57992d9cfe684598d619c'
MIG129 = {'89cd93c9551d91ee4b80b2d25c84accc5c515565bbce4d5e2f3f167aa3b6dac7',
          '8baae7cd7f029f585a055fdbad7f09f345ba6216607370e4de87e60e4d526916'}
# Apple osfmk/mach/Makefile:106,326. UU and KU are distinct even where outputs coincide.
MIG = {
    'thread_act': (False,31,{'thread_terminate':3600,'thread_get_exception_ports_info':3630},
        '76125ae98399ee942cc83c1acc2433194c0658823776faf77afad335350fdca9'),
    'resource_notify': (True,5,{'cpu_usage_violation':827800,'file_descriptors_violation':827804},
        'e7d86e89ab180ab2a6bd14ace40ee13fd010ccb6be566a7384918b5e2c67a103'),
}
TABLES = {'thread_act':(30,'42f5e9a503278e0ba82dcf6cb9c417576ffff0818ed2282c9e74f3bb55eed97d'),
          'resource_notify':(5,'1a7a87ce8dbd693eddefe95a1799e82b59b082f465fe5ee2e67ec05810943a09')}
SERVICE = {'thread_call_enter','thread_call_allocate_with_options','thread_call_cancel_wait'}
CORE = SERVICE | {'thread_call_enter1','adjust_cont_time_thread_calls'}
EXTERNAL = {'kernel_thread_start_priority','waitq_init','zalloc','zfree',
            'lck_ticket_init','lck_ticket_lock','lck_ticket_unlock'}
PROBE = b"""
#include <kern/thread_call.h>
#include <kern/startup.h>
typedef thread_call_t (*alloc_fn)(thread_call_func_t, void *, thread_call_priority_t, thread_call_options_t);
typedef boolean_t (*single_fn)(thread_call_t);
#define EXPECT(fn, type) _Static_assert(__builtin_types_compatible_p(__typeof__(&(fn)), type), #fn)
EXPECT(thread_call_allocate_with_options, alloc_fn);
EXPECT(thread_call_enter, single_fn);
EXPECT(thread_call_cancel_wait, single_fn);
_Static_assert(THREAD_CALL_PRIORITY_KERNEL == 1 && THREAD_CALL_OPTIONS_ONCE == 1, "call options");
_Static_assert(STARTUP_SUB_THREAD_CALL == 14 && STARTUP_RANK_FIRST == 0, "startup order");
_Static_assert(sizeof(struct startup_entry) == 24 && __builtin_offsetof(struct startup_entry,func) == 8,"startup layout");
_Static_assert(sizeof(void*) == 8 && sizeof(thread_call_options_t) == 4, "ABI");
"""

def pin(helper):
    if helper.is_symlink() or hashlib.sha256(helper.read_bytes()).hexdigest()!=HELPER:
        raise ValueError('helper pin')
    spec=importlib.util.spec_from_file_location('verified_provider',helper)
    g=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    return g

def check_table(g, name, raw):
    rows=re.findall(rb'\{\s*"([a-zA-Z0-9_]+)"\s*,\s*([0-9]+)\s*\}',raw)
    n,digest=TABLES[name]
    g.check(len(rows)==n and len({i for k,i in rows})==n and len({k for k,i in rows})==n)
    g.check(all(b'__Request__'+k+b'_t' in raw for k,i in rows))
    g.check(g.sha(b''.join(k+b' '+i+b'\n' for k,i in sorted(rows)))==digest)

def inputs(g,src,work,cc,tool,exact):
    gen=work/'generated'
    mk=(gen/'osfmk/Makefile').read_text()
    rules=(src/'osfmk/mach/Makefile').read_text()
    g.check(mk.splitlines().count('thread_call.o: $(SOURCE_DIR)/osfmk/kern/thread_call.c')==1)
    for name,(sender,_,_,_) in MIG.items():
        block=rules.split(('MIG_KUHDRS' if sender else 'MIG_UUHDRS')+' =',1)[1].split('\n\n',1)[0]
        g.check(re.search(r'(?m)^\s*'+name+r'\.h\s',block))
    defs=re.findall(r'(?m)^export[ \t]+CONFIG_DEFINES[ \t]*=(.*)$',mk)
    g.check(len(defs)==1)
    vec=shlex.split(defs[0])
    g.check(g.sha(b''.join(x.encode()+b'\0' for x in vec))==g.CONFIG['osfmk'])
    g.check({'-DCONFIG_PMAP_PPL','-DCONFIG_KERNEL_INTEGRITY','-DCONFIG_SECURE_BSD_ROOT','-DDEVELOPMENT'}<=set(vec))
    g.check(g.sha((gen/'osfmk/meta_features.h').read_bytes())=='17f8534bc237b2c4016250fdbfc1b83ab30e2402880c6efa052b3b7978bea5c7')
    # The verified helper is loaded into a private module, never changed on disk.
    old=g.MIG_HEADERS
    try:
        g.MIG_HEADERS=MIG
        inc=g.generate_mig(src,work,cc,tool,vec,exact)
    finally:
        g.MIG_HEADERS=old
    for name in MIG:
        check_table(g,name,(inc/'mach'/(name+'.h')).read_bytes())
    g.emit('MIG','2/2 interfaces, 35/35 routine IDs')
    paths=[inc,work/'export',gen/'osfmk',gen/'pexpert',gen/'bsd',
           *(src/d for d in ('osfmk','pexpert','libkern','bsd','iokit','.','EXTERNAL_HEADERS','osfmk/libsa'))]
    return [*g.TARGET,*g.FLAGS,*('-I'+str(p) for p in paths),*vec,
            '-DMACH_KERNEL_PRIVATE=1','-DMACH_KERNEL=1','-include',gen/'osfmk/meta_features.h']

def source_checks(g,src,base,cc,flags):
    path=src/'osfmk/kern/thread_call.c'
    g.check(g.sha(path.read_bytes())==SOURCE)
    amended=g.layout_gate(src,base,cc,flags)
    before=g.run([cc,*flags,'-E','-P',path],base).decode()
    after=g.run([cc,*amended,'-E','-P',path],base).decode()
    g.pp_check(before,after)
    g.check(all(k in after for k in (*CORE,'__kalloc_type,','thread_call_zone',
            '__builtin_xnu_type_summary(thread_call_data_t)','__builtin_xnu_type_signature(thread_call_data_t)',
            'THREAD_CALL_RESCHEDULE','thread_call_initialize','STARTUP_SUB_THREAD_CALL','zone_require')))
    dep=g.run([cc,*amended,'-M','-MT','verified',path],base).decode()
    g.check(all('/mach/'+name+'.h' in dep for name in MIG) and '/comparison/arm/pmap/pmap.h' in dep)
    g.emit('thread_call','source, two MIG dependencies, unchanged typed expressions, two identifier-only changes')
    g.run([cc,*amended,'-x','c','-fsyntax-only','-'],base,PROBE)
    g.emit('thread_call','3/3 prototypes, ONCE and startup ABI')
    return path,amended

def relocations(g,obj):
    # Check section-backed evidence, not strings in a preprocessed translation unit.
    raw=obj.read_bytes()
    names=g.sections(obj)
    g.check(names.get(b'__text',0)>0 and names.get(b'__kalloc_type',0)>0)
    g.check(b'site.thread_call_data_t\0' in raw)
    ncmds,cmdsize=struct.unpack_from('<II',raw,16)
    at=32
    found=set()
    for i in range(ncmds):
        cmd,n=struct.unpack_from('<II',raw,at)
        if cmd==0x19:
            for j in range(struct.unpack_from('<I',raw,at+64)[0]):
                pos=at+72+80*j
                name,seg,addr,size,off,align,rel,cnt=struct.unpack_from('<16s16sQQIIII',raw,pos)
                name,seg=name.rstrip(b'\0'),seg.rstrip(b'\0')
                if name not in (b'__init_entry_set',b'__kalloc_type'): continue
                g.check(name not in found and 32+cmdsize<=off and off+size<=len(raw))
                g.check(cnt>0 and 32+cmdsize<=rel and rel+cnt*8<=len(raw))
                offsets=set()
                for k in range(cnt):
                    slot,desc=struct.unpack_from('<II',raw,rel+8*k)
                    if (desc>>28)==0 and (desc>>25)&3==3 and not desc&(1<<24):
                        g.check(slot+8<=size)
                        offsets.add(slot)
                if name==b'__kalloc_type':
                    g.check(seg==b'__DATA_CONST' and len(offsets)>=2)
                else:
                    g.check(seg==b'__BOOTDATA' and size and not size%24)
                    matches=[p for p in range(0,size,24) if struct.unpack_from('<II',raw,off+p)==(14,0)]
                    g.check(len(matches)==1 and matches[0]+8 in offsets)
                found.add(name)
        at+=n
    g.check(len(found)==2)
    return names[b'__kalloc_type']

def inspect(g,obj,table):
    defs,refs=g.object_sets(obj)
    text=set(re.findall(r'(?m)^\s*[0-9a-fA-F]+[ \t]+T[ \t]+_(\S+)$',table))
    g.check(CORE<=text and all(('_'+s).encode() in defs for s in CORE))
    g.check(all(('_'+s).encode() in refs for s in EXTERNAL))
    size=relocations(g,obj)
    g.emit('thread_call Mach-O','3/3 service exports; 7/7 expected imports; typed_bytes=%d, startup=14:0, refs=%d' % (size,len(refs)))

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    mode=ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--xcode',type=Path)
    mode.add_argument('--preflight-only',type=Path)
    ap.add_argument('--xnu',required=True,type=Path)
    ap.add_argument('--migcom',type=Path)
    ap.add_argument('--provider',type=Path,default=Path(__file__).resolve().with_name('provider_gate.py'))
    args=ap.parse_args()
    if bool(args.migcom)!=bool(args.preflight_only): ap.error('--migcom only with --preflight-only')
    stage='pinned helper'
    try:
        g=pin(args.provider)
        with tempfile.TemporaryDirectory(dir='/tmp',prefix='xnu-thread-call-') as tmp:
            base=Path(tmp).resolve()
            stage='toolchain'
            if args.xcode:
                cc=g.apple(args.xcode.resolve(strict=True))
                mig=g.apple_mig(cc)
                host=cc
                hflags=g.macos_host_flags()
                for name,statement in g.PROBES.items():
                    stage='capability'+name
                    g.capability(name,statement,cc,base)
                g.emit('toolchain','Apple-signed clang and migcom; 4/4 required features')
            else:
                cc=args.preflight_only.resolve(strict=True)
                mig=args.migcom.resolve(strict=True)
                host=shutil.which('cc')
                hflags=()
                g.check(host and g.sha(mig.read_bytes()) in MIG129 and
                        b'19.1.7' in g.run([cc,'--version']))
                g.emit('toolchain','Linux preflight, no Apple object')
            stage='original tree and DEVELOPMENT configuration'
            src=args.xnu.resolve(strict=True)
            g.verify_tree(src)
            g.prepare(src,base,host,hflags)
            stage='MIG generation'
            flags=inputs(g,src,base,cc,mig,bool(args.preflight_only))
            stage='thread_call source and ABI'
            path,amended=source_checks(g,src,base,cc,flags)
            if args.preflight_only:
                g.emit('thread_call preflight','PASS; Apple object NOT TESTED')
                return 0
            stage='Apple compile'
            obj=base/'thread_call.o'
            g.run([cc,*amended,'-c',path,'-o',obj],base)
            g.check(g.sha(path.read_bytes())==SOURCE)
            stage='Apple symbol, typed allocation and startup evidence'
            inspect(g,obj,g.run(['/usr/bin/xcrun','nm','-g',obj],base).decode())
            g.emit('thread_call compile-only','PASS; no link, callback, FKI entry, guest or phone')
        return 0
    except (OSError,ValueError,RuntimeError,IndexError,KeyError,sp.SubprocessError,struct.error) as err:
        print(stage+': FAIL ('+type(err).__name__+')',flush=True)
        return 1
    except Exception:
        print(stage+': FAIL',flush=True)
        return 1

if __name__=='__main__':
    sys.dont_write_bytecode=True
    sys.exit(main())
