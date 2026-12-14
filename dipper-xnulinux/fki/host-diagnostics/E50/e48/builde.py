#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Isolated single supervisor relinks. Reject any change to exposed ABI."""
from pathlib import Path
import hashlib,sys,os,re,json,shutil
import witness,link45 as link
from link45 import digest,match,check,NM,REL,run,HERE
from extract47 import ABI
CASES=('observe','stop')
def pin(tree):
    link.pin(tree)
    match(tree/'linux/kernel/time/timer.c','1d3af9fefdb6f33973f415239367bcfaec09a6adb16f7e496cc1ce6c57c27f84')
    match(tree/'linux/kernel/sched/core.c','f28f8b0253125f6e9f95f98c59ef6f7bbee39f5d1876c2564491d53dd64f8ddc')
    match(tree/'linux/include/linux/sched.h','91c2960a4497fac99de67f8456efaed2cc38a61f3ce5266cc45de410648fdb6c')
    match(tree/'linux'/REL/'linux64_abi.h','7b8cd746a04cbaf5c034308781857e43548bc564669903c7736e6cfc9ec605a1')
    match(tree/'linux/include/linux/kernel.h','faac957896f7baa62e7f6d6f20362a1c9dd94231694718daa84a577011bd4bce')
    match(tree/'linux/arch/arm64/include/asm/barrier.h','1916bd7657459d59adbf4cadd08a605baf5ec256374eefb6d567644cf325983f')
    link_base=(HERE/'link45.py').read_text().replace("        '-fmacro-prefix-map='+str(HERE)+'/=',\n",'',1).replace("extra_expected.update({'__might_sleep','memzero_explicit'", "extra_expected.update({'memzero_explicit'")
    check(hashlib.sha256(link_base.encode()).hexdigest()=='a58b27df541de031d40cf75e7b23f3642578735810f231fd3a0d97227424dbe0','link adapter changed')
    source=(HERE/'suite45.py').read_bytes()
    original=source.replace(b'"tcg,thread=multi" if n == 2 else "tcg,thread=single"',b'"tcg,thread=single"')
    check(original!=source and hashlib.sha256(original).hexdigest()=='3f68ce8d8d0dfbd1b5ed3fb06529ec08324bad1afe61a77621e6991b3bf1885d','runner changed')
    match(tree/'linux'/REL/'upstream_fki.h',ABI)
    match(HERE/'g47-io.inc','1c9222ac0b150e5c9fbe6055e5aaaba52f1354cc04c684451123dd8dc83abf53')
    match(HERE/'c47-value.inc','b1a5f87d5b31ca6eb27d19d7b3b062bb6e93a88d0474e51a4aeccda367950898')
    check(digest(shutil.which('aarch64-linux-gnu-objdump'))=='b9ae08c9c02c91ced02b80a140c937ba119fe073872fff701f67477bf597a5eb','disassembler')
def verify(tree,d):
    def syms(*args):
        return {line.split()[-1] for line in run(NM,*args).decode().splitlines() if line.strip()}
    def opcodes(name):
        b=run('aarch64-linux-gnu-objdump','-d','--disassemble='+name,d/'host.o')
        return re.findall(r'(?m)^\s*[0-9a-f]+:\s+([0-9a-f]{8})\s',b.decode())
    base=syms('-g','--defined-only',tree/'out'/REL/'fki49_builtin.o')
    check(syms('-g','--defined-only',d/'host.o')==base and len(base)==29,'public ABI changed')
    names=syms('--defined-only',d/'vmlinux')
    check('g47_peer_worker' in names and not any(n.startswith(('fki_chan_','__ksymtab_g47','__ksymtab_e48','__ksymtab_fki')) for n in names),'private peer or export')
    check(not {'xnu_init','fki_random_wait','fki_random','fki49_is_owner_worker','fki_blob_get','fki_blob_put','fki_events','fki_event_raise','fki_idle_until','fki_kick_cpu'}&names,'added service')
    ver=opcodes('fki_version')
    caps=opcodes('fki_caps')
    check(ver==['12800bc0','d65f03c0'] and caps==['d2800000','d65f03c0'],'admission changed')
    return dict(public_delta=0,global_count=len(base),version_words=ver,caps_words=caps)
def build(tree,work):
    os.umask(0o077)
    pin(tree)
    work.mkdir(mode=0o700)
    orig=Path.cwd()
    all_cases={}
    for name in CASES:
        print('build',name,file=sys.stderr,flush=True)
        d=work/name
        try:
            info=link.create(tree,d,name)
            info.update(verify(tree,d))
            all_cases[name]=info
        finally:
            os.chdir(orig)
    check(len({m['image'] for m in all_cases.values()})==len(CASES),'duplicate images')
    (work/'builds.json').write_text(json.dumps(all_cases,indent=2)+'\n')
    pin(tree)
    return all_cases
if __name__=='__main__':
    build(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
