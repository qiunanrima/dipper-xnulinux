#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline single-supervisor test relink of C30S using C38V's build manifest."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys

HERE=Path(__file__).resolve().parent
REL=Path('drivers/dipper_fki49')
CROSS='aarch64-linux-gnu-'
CC=CROSS+'gcc'
NM=CROSS+'nm'
LD=[CROSS+'ld','-EL','-maarch64elf']
MANIFEST='11fb88cd3951ac226e471f770fba31b7732c988ae9383959faf2f97e3a086b77'
BASE='73b116fb45a14389eb01ae4d33eac7c2a69eca3fd96709e4bce2c560fd9212f7'
SHADOW='f3faa0e9773f42b4f2d5927c56e0fb79f4a749142ce06226c704a96a4e261a5d'
RD='9c8f7a599a07913c4718e6762463d01ab5ef4403c89105ce2cab4955221e66d5'
MODES=('off','on','observe','cancel','compete','stop','nogo')

def check(src, why):
    if not src:
        raise ValueError(why)
def digest(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def match(p, expected):
    check(p.is_file() and not p.is_symlink() and digest(p)==expected,p.name+' changed')
def run(*args, **kwargs):
    return sp.check_output(list(args), **kwargs)
CFLAGS = """
-D__KERNEL__ -mlittle-endian -Wall -Wundef -Wstrict-prototypes -Wno-trigraphs -fno-strict-aliasing
-fno-common -fshort-wchar -Werror-implicit-function-declaration -Wno-format-security -std=gnu89
-fno-PIE -mgeneral-regs-only -DCONFIG_AS_LSE=1 -fno-asynchronous-unwind-tables -mpc-relative-literal-loads
-fno-pic -fno-delete-null-pointer-checks -Wno-frame-address -Wno-format-truncation -Wno-format-overflow
-Wno-int-in-bool-context -Wno-address-of-packed-member -Wno-attribute-alias -O2 -fno-allow-store-data-races
-DCC_HAVE_ASM_GOTO -Wframe-larger-than=2048 -fstack-protector-strong -Wno-unused-but-set-variable
-Wno-unused-const-variable -fno-omit-frame-pointer -fno-optimize-sibling-calls -fno-var-tracking-assignments
-Wdeclaration-after-statement -Wno-pointer-sign -Wno-stringop-truncation -Wno-zero-length-bounds
-Wno-array-bounds -Wno-stringop-overflow -Wno-restrict -Wno-maybe-uninitialized -fno-strict-overflow
-fno-merge-all-constants -fmerge-constants -fno-stack-check -fconserve-stack -Werror=implicit-int
-Werror=strict-prototypes -Werror=date-time -Werror=incompatible-pointer-types -Werror=designated-init
-Wno-packed-not-aligned
""".split()
RNG = {"drivers/char/random.c": "cc40581fa963f295cadb5a5e19084ec9d71c23cad5052d151b3122b1028d2c13",
       "include/linux/random.h": "7c1cbf4ebf11286223e47219cfdd508402db8a74c8a67ce628b6e65e14e9c2e8"}
RNG.update({
    "kernel/kthread.c": "9a6d10fb047a9e5f295c4bd68a29032f1988925294e44ec06bd9192fc79cef71",
    "kernel/notifier.c": "d7bb7d96f1e1fbccf1d994940a9f02c211da8df7aeb5563a6cc2e5708bfaa047",
    "include/linux/wait.h": "eca38ae18e032605386dff88c7f3ce9f103bf873b5eeefb9a7f09d1a7725de83",
    "kernel/sched/wait.c": "a57324c4326a0828be29b92f3189d78e4bbf052dc0050cc64c93c07cff935fa4"
})

RNG.update({
    "kernel/cpu.c": "457767a0086e0337e82e522471358bf01ad4949f860a7c9dc13e2cfd07399fa5",
    "kernel/sched/completion.c": "788ea255f3ecfa6e5ca7a6f2d9ef2689dcd633cef90e49c811c7d73587397130",
    "include/linux/cpu.h": "4466a2d902c45e66fc8f2ebc0635798ba374daa1d04e36656406e62d86f92199"
})
PRIOR = {
    "preflight.h":"db263ab3be1cba0913707e70ec69dab2ff20d2c08e4469e59e2347327b928b9a",
    "rng_wait_private.h":"cc1f42beb425a12ec406f4de51225e9a735ce036e4c852c60e9e396983f25451"
}
INSERT_AFTER = {
    22: '#include "owner-check.h"\n',
    58: '\tcancel = r44_owner_check();\n\tif (cancel)\n\t\tgoto done;\n',
    87: '\trc = r44_before_lock();\n\tif (rc)\n\t\treturn rc;\n',
}
def generate(src):
    lines = src.splitlines(keepends=True)
    check(lines[21].strip()=="static DECLARE_COMPLETION(finished);" and
          lines[57].strip()=="goto done;" and lines[86].strip()=="if (rc) return rc;",
          "supervisor anchors")
    complete = []
    for num, line in enumerate(lines, 1):
        complete.append(line)
        if num in INSERT_AFTER:
            complete.append("#ifdef R44_OWNER_PROOF\n" + INSERT_AFTER[num] + "#endif\n")
    result = ''.join(complete)
    reverse = result
    for hook in INSERT_AFTER.values():
        token = "#ifdef R44_OWNER_PROOF\n" + hook + "#endif\n"
        check(reverse.count(token)==1, "hook identity")
        reverse = reverse.replace(token, "")
    check(reverse == src, "supervisor text changed")
    return result


PRIOR['owner-check.h']='93e4f543a0f2a03e097b3bdb2a78ca2130d97c3fdd1c66295efa0823e4303820'
RNG['init/main.c']='638a4549b96cb70d8ed0bc563d20e175c2ab9f4b2e88a74e16f36d8255951808'
RNG['drivers/dipper_fki49/Makefile']='461aa523e82940a76e770865378ae22ce7ca748a738416e208625e0fceef8dc8'
RNG['drivers/dipper_fki49/drain.c']='165e73a31767d9776bfaaf086cfea0f72a984c48c14768c800098ff396d087fd'
RNG['drivers/dipper_fki49/fki49_port.c']='04ca85b4966734f1571eaf157e3c0d01c922414e12312c2b03fb87aef5ffded6'
RNG['drivers/dipper_fki49/signal49.c']='80143af895cc58d81301a7da29c85f881f77c08a9b7e78378e1398093d3a8bcb'
RNG['drivers/dipper_fki49/upstream_selected.inc']='91191af87e0ba45f8007af2f1ee0260428d9e906eaba491590983603f2b965ea'

RNG['lib/string.c']='18f5074a7e9dad6d6c4725057ef8746dc5eb38ff1f996d633105960335f8ac7f'
RNG['include/linux/string.h']='91ca049e19ce1e4015dfac08f4a9036fe53b0c6b8ec58db1dbcb76b08a794e55'

RNG['include/linux/spinlock.h']='2034fdf80d02ca179a61c119bf75d8fc2cc24c429dad7c600cff29d7b1f7fc88'
RNG['kernel/locking/spinlock.c']='ec59a512ac77889ec96c945a59ffa08a05faf2c24269894bfd487b848d73f6fb'
RNG['include/linux/spinlock_api_smp.h']='13c2e9661ef456db446c11e36315dcfc4bbb249415912b0f27abc76bf03eca62'

def pin(tree):
    match(HERE/'inputs.json', MANIFEST)
    pins=json.loads((HERE/'inputs.json').read_text())
    match(tree/'raminit/ram.cpio', RD)
    for directory, table in [(tree/'linux',pins['linux']), (tree/'out',pins['out']),
                             (tree/'linux',RNG),(HERE,PRIOR)]:
        for name,expected in table.items():
            match(directory/name,expected)
    for prog,key in pins['tools'].items():
        check(digest(shutil.which(prog))==key,prog+' changed')
    check(len({p for p in set(pins['linux'])|set(RNG) if Path(p).parent==REL})==14,'source pins')
    names={Path(p).name for p in set(pins['linux'])|set(RNG) if Path(p).parent==REL}
    check({p.name for p in (tree/'linux'/REL).iterdir()}==names,'unexpected include or artifact')
    return pins

def create(tree,dest,mode,consumer=False):
    check(mode in MODES,'mode')
    pins=pin(tree)
    src=tree/'linux'
    out=tree/'out'
    dest.mkdir(mode=0o700)
    os.chdir(dest)
    os.environ.update(HOME=str(dest),TMPDIR=str(dest),LC_ALL='C')
    REL.mkdir(parents=True)
    sup=REL/'supervisor.c'
    sup.write_text(generate((src/sup).read_text()))
    match(sup,SHADOW)
    if mode not in ('off','on'):
        from witness import instrument
        instrument(sup,HERE/'owner-check.h',mode)
    inc=run(CC,'-print-file-name=include').decode().strip()
    includes=['-nostdinc','-isystem',inc,*['-I'+str(d) for d in (
        src/'arch/arm64/include',out/'arch/arm64/include/generated/uapi',
        out/'arch/arm64/include/generated',src/'include',out/'include',
        src/'arch/arm64/include/uapi',src/'include/uapi',out/'include/generated/uapi',
        src/REL,HERE)],'-include',src/'include/linux/kconfig.h']
    options=[] if mode=='off' else ['-DR44_OWNER_PROOF=1','-DCONFIG_XNL49_R42_LINUX_TEST=1',
                                     '-DCONFIG_XNL49_R43_LINUX_TEST=1']
    run(CC,*includes,*CFLAGS,'-fmacro-prefix-map='+str(dest)+'/=',
        '-fmacro-prefix-map='+str(HERE)+'/=',
        '-DKBUILD_BASENAME="supervisor"','-DKBUILD_MODNAME="fki49_builtin"',
        *options,'-c','-o','supervisor.o',dest/sup)
    original=out/REL/'supervisor.o'
    check((digest('supervisor.o')==digest(original))==(mode=='off'),'off comparison')
    def globals_(p):
        return {s.split()[-1] for s in run(NM,'-g','--defined-only',p).decode().splitlines()}
    def imports(p):
        return {s.split()[-1] for s in run(NM,'-u',p).decode().splitlines()}
    check(globals_(original)==globals_('supervisor.o')=={'fki49_hostcall_v8'},'new global')
    orig=imports(original)
    now=imports('supervisor.o')
    check(orig <= now and not any(x.startswith(('fki','xnu')) for x in now-orig),'FKI changed')
    check(not {'send_sig','kill_pid','kernel_sigaction'} & now,'signal added')
    extra_expected=set("""
        __stack_chk_fail __stack_chk_guard __wake_up cpu_number finish_wait init_wait_entry
        jiffies kthread_bind kthread_create_on_node kthread_should_stop kthread_stop
        prepare_to_wait_event register_random_ready_notifier rng_is_initialized schedule
        schedule_timeout unregister_random_ready_notifier wait_for_random_bytes wake_up_process
    """.split())
    if mode not in ('off','on'):
        extra_expected.update({'__might_sleep','memzero_explicit','_raw_spin_lock_irqsave','_raw_spin_unlock_irqrestore'})
    check(now-orig==(set() if mode=='off' else extra_expected),'unreviewed kernel call')
    rng=sorted(x for x in now if re.search('rand|rng|entropy',x))
    check(rng==([] if mode=='off' else ['register_random_ready_notifier','rng_is_initialized',
                     'unregister_random_ready_notifier','wait_for_random_bytes']),'RNG imports')
    linked=out/REL
    inject=[]
    if consumer:
        check(mode in ('on','observe'),'only R45 on or observe')
        prior=json.loads((HERE/(mode+'-build.json')).read_text())
        check(digest('supervisor.o')==prior['supervisor_object'],'owner changed')
        run(CC,*includes,*CFLAGS,'-fmacro-prefix-map='+str(HERE)+'/=',
            '-DKBUILD_BASENAME="r46"','-DKBUILD_MODNAME="r46"','-DR46_DISPOSABLE_VIRT=1',
            '-c','-o','consumer.o',HERE/'consumer.c')
        check(not globals_('consumer.o'),'global symbol on consumer')
        extra_calls=imports('consumer.o')
        check(not any(x.startswith(('xnu','fki')) for x in extra_calls),'consumer contacts FKI')
        check(sorted(x for x in extra_calls if re.search('rand|rng|entropy',x))==
              ['rng_is_initialized','wait_for_random_bytes'],'unexpected RNG call')
        check(not {'kill_pid','send_sig','kernel_sigaction'} & extra_calls,'signal added')
        inject=['consumer.o']
    run(*LD,'-r','-o','host.o',linked/'fki49_port.o',linked/'readiness49.o',
        *inject,'supervisor.o',linked/'drain.o',linked/'signal49.o')
    run(*LD,'-r','-o','leaf.o','host.o')
    leaves=['leaf.o' if p==str(REL/'built-in.o') else out/p for p in pins['drivers']]
    run(*LD,'-r','-o','drivers/built-in.o',*leaves)
    if mode=='off':
        for generated,old in [('host.o',REL/'fki49_builtin.o'),('leaf.o',REL/'built-in.o'),
                              ('drivers/built-in.o','drivers/built-in.o')]:
            check(digest(generated)==digest(out/old),'off relink '+generated)
    objects=['drivers/built-in.o' if f=='drivers/built-in.o' else out/f for f in pins['ordered']]
    group=[*objects[:2],'--start-group',*objects[2:],'--end-group']
    link=[*LD,'--no-undefined','-X','-z','norelro','--fix-cortex-a53-843419','--build-id',
          '-T',out/'arch/arm64/kernel/vmlinux.lds']
    extra=[]
    for j in (1,2):
        run(*link,'-o','stage',*group,*extra)
        table=run(NM,'-n','stage')
        asm=run(out/'scripts/kallsyms','--base-relative',input=table)
        path=Path(f'.tmp_kallsyms{j}.S')
        path.write_bytes(asm)
        extra=[f'.tmp_kallsyms{j}.o']
        run(CC,*includes,'-D__KERNEL__','-mlittle-endian','-D__ASSEMBLY__','-fno-PIE',
            '-DCONFIG_AS_LSE=1','-DCC_HAVE_ASM_GOTO','-DTEXT_OFFSET=0x00080000','-c',
            '-o',*extra,path)
    run(*link,'-o','vmlinux',*group,*extra)
    run(out/'scripts/sortextable','vmlinux')
    for elf in ['vmlinux','stage']:
        run('sh',src/'scripts/mksysmap',elf,elf+'.map',env={**os.environ,'NM':NM})
    check(digest('vmlinux.map')==digest('stage.map'),'symbol map instability')
    if mode=='off':
        check(digest('vmlinux.map')==digest(out/'System.map'),'System.map mismatch')
        check(digest('vmlinux')==digest(out/'vmlinux'),'vmlinux mismatch')
    table=Path('vmlinux.map').read_text().splitlines()
    for name,num in [('fki49_hostcall_v8',1),('run_fki49',1),('probe_worker',1),
                     ('fki_random_wait',0),('fki_random',0),('xnu_init',0)]:
        check(sum(s.split()[-1]==name for s in table)==num,'symbol '+name)
    run(CROSS+'objcopy','-O','binary','-R','.note','-R','.note.gnu.build-id','-R','.comment',
        '-S','vmlinux','test.virt')
    image=Path('test.virt').read_bytes()
    check(image[56:60]==b'ARM\x64' and (int.from_bytes(image[24:32],'little') & 7)==2,
          'not ARM64 4K Image')
    check((digest('test.virt')==BASE)==(mode=='off'),'base image mismatch')
    check(pin(tree)==pins,'input drift')
    if consumer:
        check(globals_('host.o')==globals_(linked/'fki49_builtin.o'),'changed globals')
        for name in ('r46_front','r46_back','r46_consume'):
            check(sum(s.split()[-1]==name for s in table)==1,'consumer '+name)
    result=dict(mode=mode,target='C30S virt ARM64 4.9.337 4K', matched_FKI_sources=14,
                image=digest('test.virt'), supervisor_source=digest(sup),
                supervisor_header=digest(REL/'owner-check.h' if (REL/'owner-check.h').is_file()
                                         else HERE/'owner-check.h'),
                supervisor_object=digest('supervisor.o'),elf=digest('vmlinux'),
                vmlinux_map=digest('vmlinux.map'), fki_imports_added=[], rng_imports=rng,
                one_supervisor=True, xnu_entry=False)

    if consumer:
        result.update(consumer_object=digest('consumer.o'),consumer_imports=sorted(extra_calls))
    return result

if __name__=='__main__':
    os.umask(0o077)
    print(json.dumps(create(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve(),sys.argv[3],len(sys.argv)>4 and sys.argv[4]=='consumer'),indent=2))
