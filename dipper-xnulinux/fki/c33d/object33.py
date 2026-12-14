#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static evidence from a linked, bounded ARM64 Linux-only built-in diagnostic."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json
import re
from struct import unpack_from
import subprocess
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare33 import D, check, pin, sha, write, CONFIG

CFG = {'stock':CONFIG,
       'default':'632a00dd09d5fa273eea6c9fdc016cc39ae31b6adbda98e6a0475314169b7e8a',
       'on':'8870d155af2745a0e3ad9ea3f57d5050c29795b9e25963795f521e5aeba20975'}
OPT = 'CONFIG_XNL49_DIPPER_FKI_DIAG'
LINKED = set("""fki_num_cpus fki_bind_cpu fki_cpu_id fki_counter fki_counter_frequency
fki_realtime fki_log fki_thread_start fki_thread_stop fki_thread_should_stop
fki_thread_wait fki_thread_wake fki_msleep""".split())
DIAG = set("""fki49_drain_console fki49_hostcall_v8 fki49_worker_checkpoint fki49_worker_gate
r49_begin r49_builtin_check r49_end r49_inspect r49_note r49_observe_linked r49_unavailable""".split())
PUBLIC_NAMES = LINKED | set("fki_caps fki_fatal_signal_pending fki_fault_register fki_fault_unregister fki_version".split())
NAMES = PUBLIC_NAMES | DIAG
DENY = {'fki_version':['12800bc0','d65f03c0'], 'fki_fault_register':['12800bc0','d65f03c0'],
        'fki_caps':['aa1f03e0','d65f03c0']}
ROOTS = ('run_fki49','__initcall_run_fki497')
ON = (OPT+'=y\n').encode()
OFF = ('# '+OPT+' is not set\n').encode()
POLICY = """ARM64 ARM64_4K_PAGES ARM64_VA_BITS_39 SMP ARCH_QCOM ARCH_SDM845
MACH_XIAOMI_SDM845 MACH_XIAOMI_E1N IKCONFIG IKCONFIG_PROC KALLSYMS KALLSYMS_ALL
USB_DWC3 USB_DWC3_MSM USB_DWC3_DUAL_ROLE USB_GADGET USB_F_FS CONFIGFS_FS
USB_CONFIGFS USB_CONFIGFS_F_FS USB_CONFIGFS_UEVENT POWER_RESET_QCOM
PSTORE PSTORE_RAM PSTORE_CONSOLE SCSI_UFS_QCOM ARM_SMMU QCOM_KGSL QCOM_KGSL_IOMMU
ARM64_PAN ARM64_SW_TTBR0_PAN RANDOMIZE_BASE CC_STACKPROTECTOR_STRONG CC_WERROR
SECURITY_SELINUX BLK_DEV_INITRD""".split()


def checks_config(path,mode):
    pin(path, CFG[mode])
    data=path.read_bytes()
    check(all(('CONFIG_'+key+'=y\n').encode() in data.splitlines(True) for key in POLICY),
          'unexpected board policy')
    check(b'CONFIG_INITRAMFS_SOURCE=""\n' in data.splitlines(True) and
          b'CONFIG_ARM64_VA_BITS=39\n' in data.splitlines(True), 'board assumptions')
    key={'stock':b'', 'default':OFF, 'on':ON}[mode]
    check(data.count(OPT.encode())==int(bool(key)), 'multiple or missing option')
    if key:
        check(data.count(key)==1, 'wrong branch')
        data=data.replace(key,b'')
    check(sha256(data).hexdigest()==CONFIG, 'unrelated config delta')
    return CFG[mode]


def run(*cmd):
    return subprocess.check_output(cmd,text=True)


def sections(obj):
    data=obj.read_bytes()
    check(data[:6]==b'\x7fELF\x02\x01' and unpack_from('<H',data,18)[0]==183,'ELF AArch64')
    start=unpack_from('<Q',data,40)[0]
    step,n,idx=unpack_from('<HHH',data,58)
    check(step==64 and 0<idx<n<10000 and start+n*step<=len(data),'ELF section bounds')
    sec=[unpack_from('<IIQQQQIIQQ',data,start+i*step) for i in range(n)]
    check(sec[idx][1]==3 and sec[idx][4]+sec[idx][5]<=len(data),'ELF string table')
    string=data[sec[idx][4]:sec[idx][4]+sec[idx][5]]
    mapping={}
    for i,el in enumerate(sec):
        name=string[el[0]:string.index(b'\x00',el[0])].decode('ascii')
        check(name not in mapping, 'duplicate ELF section '+name)
        mapping[name]=(i,el)
    return data,mapping


def sec_hash(data,section):
    _,el=section
    offset,size=el[4:6]
    check(offset+size<=len(data) and el[1]!=8,'no data')
    return sha256(memoryview(data)[offset:offset+size]).hexdigest()


def symbolcheck(data, sec):
    idx,hdr = sec['.symtab']
    string=next(el for i,el in sec.values() if i==hdr[6])
    strings=data[string[4]:string[4]+string[5]]
    selected={}
    check(hdr[9]==24 and hdr[5]%hdr[9]==0,'ELF symbols')
    for pos in range(hdr[4],hdr[4]+hdr[5],hdr[9]):
        n,b,vis,si,addr,size=unpack_from('<IBBHQQ',data,pos)
        if not n or si==0:
            continue
        name=strings[n:strings.index(b'\x00',n)].decode('ascii')
        if name not in NAMES and name not in ROOTS:
            continue
        check(name not in selected,'duplicate '+name)
        selected[name]=(si,addr,size)
    return selected


def deny_output(data,sec,symbols):
    found={}
    for name,expect in DENY.items():
        si,addr,size=symbols[name]
        check(si==sec['.text'][0] and size==8,'denial function '+name)
        hdr=sec['.text'][1]
        offset=addr-hdr[3]
        check(0<=offset<=hdr[5]-size, 'function range')
        words=['%08x'%val for val in unpack_from('<II',data,hdr[4]+offset)]
        check(words==expect, 'unexpected refusal body '+name)
        found[name]=words
    return found


def calls(file):
    rows=(s.split() for s in run('llvm-readelf','-rW',file).splitlines())
    return dict(sorted(Counter(a[4] for a in rows if len(a)>=5 and
                    a[2] in ['R_AARCH64_CALL26','R_AARCH64_JUMP26'] and a[4] in NAMES).items()))


def flags(file,debug):
    data=file.read_text().splitlines()[0].split()
    check('clang' in data and '-Werror' in data and '-fstack-protector-strong' in data and
          '-g' in data and ('-g0' in data)==(not debug) and
          not any(x.startswith('-Wno-error') for x in data), 'compiler command '+file.name)


def evidence(o,debug):
    d=o/D
    obj=d/'built-in.o'
    cfg=checks_config(o/'.config','on')
    data,sec=sections(obj)
    syms=symbolcheck(data,sec)
    check(set(syms)==NAMES|set(ROOTS),'unexpected diagnostic symbols')
    check(len(NAMES)==29 and len(LINKED)==13,'name sets')
    check(('.debug_info' in sec)==debug,'Dwarf mode')
    check(not (d/'modules.order').read_bytes(),'unexpected module')
    defined=sorted([s.split()[-1] for s in run('llvm-nm','-g','--defined-only',obj).splitlines()])
    required=sorted([s.split()[-1] for s in run('llvm-nm','-u',obj).splitlines()])
    check(defined==sorted(NAMES) and len(required)==27 and
          not any(re.search('fki|r49_|xnl49|xnu',s) for s in required),'external symbol inventory')
    check(syms[ROOTS[0]][:2]==(sec['.init.text'][0],0) and
          syms[ROOTS[1]]==(sec['.initcall7.init'][0],0,8) and sec['.initcall7.init'][1][5]==8,
          'single initcall')
    rel=run('llvm-readelf','-rW',obj)
    check(re.search(r"Relocation section '\.rela.initcall7.init'[^\n]*contains 1 entries:\n"
                    r"[^\n]*\n0+\s+[0-9a-f]+\s+R_AARCH64_ABS64\s+0+\s+\.init.text \+ 0\n",rel),
          'missing initcall -> Linux diagnostic')
    edges={}
    for unit in ['fki49_port','supervisor','signal49','drain','readiness49']:
        flags(d/('.'+unit+'.o.cmd'),debug)
        edges[unit]=calls(d/(unit+'.o'))
    need={'supervisor':{'fki49_worker_gate':2,'fki49_worker_checkpoint':2,
          'r49_builtin_check':1,'fki49_drain_console':2,'fki_log':1,
          'fki_thread_start':2,'fki_thread_stop':1,'fki_thread_wake':1},
          'drain':{'fki49_hostcall_v8':1},'signal49':{'fki_thread_should_stop':2},
          'readiness49':{'fki_version':3,'fki_caps':3}}
    check(all(edges[k].get(s)==count for k,rows in need.items() for s,count in rows.items()),
          'missing or unexpected calls')
    proof={'config':cfg,'debug':debug,'object_sha256':sha(obj),'object_bytes':len(data),
           'global_definitions':defined, 'host_references':required,
           'denial_words':deny_output(data,sec,syms), 'late_initcall_relocations':1,
           'hostcall_edges':edges,'text':{n:sec_hash(data,sec[n]) for n in
           ['.text','.init.text','.altinstructions','.altinstr_replacement']}}
    if debug:
        check((o/'default.a').read_bytes()==b'!<arch>\n','not an empty off-state archive')
        proof['default_archive_bytes']=8
    return proof


if __name__=='__main__':
    path,target=map(Path,sys.argv[1:3])
    record=evidence(path,'--no-debug' not in sys.argv)
    write(target,json.dumps(record,indent=2,sort_keys=True)+'\n')
    print('PASS 29 global definitions, 27 host references, 1 late_initcall; CPU0 worker gates and refusal checked')
