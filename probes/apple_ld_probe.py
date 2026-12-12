#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Strict, non-running Apple ld fixture for XNU c54f35ca. NOT an XNU link."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess as sp
import sys
import tempfile
import time

TREE = '7416d31214cb8928ebf3a9941488cef5705b8fe7376510cd5e44d1f1a1f6c1bb'
DEV = Path('/Applications/Xcode_16.4.app/Contents/Developer')
ENTRY, ALIAS = '_xnl_probe_entry', '_xnl_probe_alias'
BASE, PLK = '0xfffffff007004000', '0xfffffff004004000'
EXTRA = b'layout-fixture-only\n'
TEST = b"""
__attribute__((used,section("__DATA,__const"))) const unsigned xnl_probe_const=0x12345678;
__attribute__((used,section("__DATA,__data"))) unsigned xnl_probe_word=0x10203040;
int xnl_probe_entry(void) { return (int)xnl_probe_word; }
"""
DEADLINE = time.monotonic() + 90

def check(ok):
    if not ok:
        raise ValueError

def emit(*values):
    print('ld-probe:', *values, flush=True)

def groups(src):
    # Verify the same complete 4,995-file input as the compiler gate.
    files = []
    check(src.is_dir() and not src.is_symlink())
    for root, ds, fs in os.walk(src):
        root = Path(root)
        if root == src and '.git' in ds:
            ds.remove('.git')
        check(not any((root/x).is_symlink() for x in ds+fs))
        files.extend((root/f).relative_to(src) for f in fs)
    check(len(files)==4995)
    h = hashlib.sha256()
    for f in sorted(files):
        check((src/f).is_file())
        h.update(f.as_posix().encode()+b'\0'+hashlib.sha256((src/f).read_bytes()).digest())
    check(h.hexdigest()==TREE)
    raw = (src/'makedefs/MakeInc.def').read_text().replace(chr(92)+'\n',' ')
    def flags(key):
        block = re.search(r'^LDFLAGS_KERNEL_'+key+r'\s*\+?=\s*(.*)$',raw,re.M)[1]
        for k,v in [('ARM64_LINK_ADDR',BASE),('ARM64_PLKSEG_ADDR',PLK),('TARGET','.')]:
            block = block.replace('$('+k+')',v)
        return [t for a in shlex.split(block) if a.startswith('-Wl,') for t in a[4:].split(',')]
    layout = flags('GEN')+flags('GENARM64')+flags('SEGARM64')
    extra = flags('ONLY')
    eflags = flags('ONLY_SUBARCH_arm64e')
    check(len(layout)==196 and layout[:2]==['-e','__start'] and layout.count('__start')==1)
    check(len(extra)==10 and extra[:2]==['-alias_list','./all-alias.exp'])
    check(eflags==['-add_split_seg_info','-kernel'])
    check(not any('$' in x for x in layout+extra))
    return layout,extra,eflags

def read_macho(path):
    check(path.is_file() and not path.is_symlink() and 32 <= path.stat().st_size <= 16*1024*1024)
    raw = path.read_bytes()
    def u(fmt,offset):
        return struct.unpack_from('<'+fmt,raw,offset)
    head = u('8I',0)
    check(head[:4]==(0xfeedfacf,0x0100000c,0,2) and 32+head[5] <= len(raw))
    off, cmds, segs, secs, symbols, pc, main = 32, [], {}, {}, {}, None, None
    for _ in range(head[4]):
        cmd,size = u('II',off)
        check(size>=8 and size%8==0 and off+size<=32+head[5])
        cmds.append(cmd)
        if cmd==0x19:
            name,va,vs,fo,fs,mx,ip,n = u('16sQQQQiiI',off+8)
            name = name.rstrip(b'\0').decode('ascii')
            check(72+80*n==size and name not in segs and fo+fs<=len(raw))
            segs[name] = (va,vs,fo,fs,mx,ip)
            for i in range(n):
                sn,sg,addr,length,loc = u('16s16sQQI',off+72+80*i)
                key = (name,sn.rstrip(b'\0').decode('ascii'))
                check(sg.rstrip(b'\0').decode('ascii')==name and key not in secs)
                check(va<=addr and addr+length<=va+vs)
                secs[key] = (addr,length,loc)
        elif cmd==0x2:
            tab,n,strings,count = u('IIII',off+8)
            check(size==24 and tab+16*n<=len(raw) and strings+count<=len(raw))
            for i in range(n):
                idx,typ,_,_,value = u('IBBHQ',tab+16*i)
                check(idx<count)
                name = raw[strings+idx:raw.index(b'\0',strings+idx,strings+count)]
                if not (typ&0xe0) and (typ&0x0f)==0xf:
                    symbols[name.decode('ascii')] = value
        elif cmd==5:  # LC_UNIXTHREAD: ARM_THREAD_STATE64, 68 32-bit words
            check(pc is None and size==288 and u('II',off+8)==(6,68))
            pc = u('Q',off+16+32*8)[0]
        elif cmd==0x80000028:
            check(main is None and size==24)
            main = u('Q',off+8)[0]
        off += size
    check(off==32+head[5] and cmds.count(2)==1)
    check(ENTRY in symbols and '__start' not in symbols)
    addr = symbols[ENTRY]
    text = segs['__TEXT']
    exec_seg = '__TEXT_EXEC' if '__TEXT_EXEC' in segs else '__TEXT'
    code,n,_ = secs[(exec_seg,'__text')]
    check(code<=addr<code+n and segs[exec_seg][5]&4)
    forbidden = {0xc,0xe,0x18|0x80000000,0x8000001f,0x80000023,0x80000028}
    stat = (pc==addr and head[6]&0x200005==0x200001 and not forbidden.intersection(cmds))
    dyn = (pc is None and main is not None and text[0]+main-text[2]==addr
           and bool(head[6]&4) and 0xe in cmds)
    def marker(segment,section):
        if (segment,section) not in secs:
            return False
        _,length,loc = secs[(segment,section)]
        return length==len(EXTRA) and raw[loc:loc+length]==EXTRA
    def perm(s,m):
        return s in segs and segs[s][4:]==(m,m)
    order = ['__TEXT','__DATA_CONST','__LINKEDIT','__TEXT_EXEC','__DATA']
    ordered = all(s in segs for s in order) and all(
        segs[a][0]+segs[a][1]<=segs[b][0] for a,b in zip(order,order[1:]))
    return dict(dynamic=dyn,static=stat,alias=symbols.get(ALIAS)==addr,
        image=text[0]==int(BASE,16),
        prelink=(marker('__PRELINK_TEXT','__probe') and segs['__PRELINK_TEXT'][0]==int(PLK,16)),
        order=ordered,permissions=perm('__TEXT',1) and perm('__TEXT_EXEC',5) and perm('__DATA_CONST',1),
        sections=exec_seg=='__TEXT_EXEC' and ('__DATA_CONST','__const') in secs,
        linkinfo=marker('__LINKINFO','__symbolsets') and perm('__LINKINFO',1))

def exercise(src,work,offline):
    emit('verifying source pin')
    layout,extra,eflags = groups(src)
    env = dict(HOME=str(work),TMPDIR=str(work),PATH='/usr/bin:/bin:/usr/sbin:/sbin',LC_ALL='C')
    def run(*cmd, data=b'', required=True):
        remaining = DEADLINE-time.monotonic()
        check(remaining>0)
        r = sp.run(cmd,input=data,stdout=sp.PIPE,stderr=sp.PIPE,cwd=work,
                   env=env,timeout=min(remaining,20))
        if required:
            check(r.returncode==0)
            return r.stdout.decode().strip()
        return r
    if offline:
        check(sys.platform=='linux')
        import shutil
        env['LD_LIBRARY_PATH'] = os.environ.get('LD_LIBRARY_PATH','')
        cc,ld = (shutil.which(t) for t in ('clang-19','ld64.lld-19'))
        check(cc and ld and '19.1.7' in run(ld,'--version'))
        sdkver,syslib = '16.5',[]
        emit('LINUX NEGATIVE CONTROL ONLY')
    else:
        check(sys.platform=='darwin' and DEV.is_dir())
        env['DEVELOPER_DIR'] = str(DEV)
        check(re.fullmatch(r'15(?:\.[0-9]+){1,2}',run('/usr/bin/sw_vers','-productVersion')))
        check(run('/usr/bin/xcodebuild','-version')=='Xcode 16.4\nBuild version 16F6')
        def xcrun(*a):
            return run('/usr/bin/xcrun','--sdk','iphoneos',*a)
        def tool(name):
            exe = Path(xcrun('--find',name)).resolve(strict=True)
            check(DEV.resolve(strict=True) in exe.parents)
            run('/usr/bin/codesign','--verify','--strict','-R=anchor apple',exe)
            return exe
        cc,ld = tool('clang'),tool('ld')
        sdk = Path(xcrun('--show-sdk-path')).resolve(strict=True)
        sdkver = xcrun('--show-sdk-version')
        check((DEV/'Platforms/iPhoneOS.platform/Developer/SDKs').resolve(strict=True)==sdk.parent)
        check(re.fullmatch(r'18\.5(?:\.0)?',sdkver))
        syslib = ['-syslibroot',sdk,'-lSystem']
        emit('Apple-signed clang+ld Xcode=16.4/16F6 iphoneos='+sdkver)
    emit('compiling fixture and original libsa/nonlto.c')
    base = ['-target','arm64-apple-ios16.5','-march=armv8-a','-mkernel','-ffreestanding',
            '-nostdinc','-fno-builtin','-fno-common','-Oz','-c','-x','c']
    srcunit = (src/'libsa/nonlto.c').read_bytes()
    check(hashlib.sha256(srcunit).hexdigest()=='59663d53583fa12d68d2d9af717cb2dae66e654d152d25130d3dbef9313b1089')
    run(cc,*base,'-','-o','fixture.o',data=TEST)
    run(cc,*base,'-fno-lto','-','-o','nonlto.o',data=srcunit)
    (work/'symbolsets.plist').write_bytes(EXTRA)
    (work/'all-alias.exp').write_text(ENTRY+' '+ALIAS+'\n')
    entry = ['-e',ENTRY]
    static = ['-pie','-static','-pagezero_size','0x0',*entry]
    mark = ['-sectcreate','__PRELINK_TEXT','__probe','symbolsets.plist']
    so = layout[layout.index('-segment_order')+1]
    reorder = ['-rename_section','__TEXT','__text','__TEXT_EXEC','__text',
               '-rename_section','__DATA','__const','__DATA_CONST','__const',
               '-segment_order',so,'-segprot','__TEXT','r--','r--',
               '-segprot','__TEXT_EXEC','r-x','r-x','-segprot','__DATA_CONST','r--','r--']
    cases = [
        ('ordinary',entry+syslib,'dynamic'),
        ('entry-negative',layout[:2]+syslib,'missing'),
        ('alias-list',entry+syslib+extra[:2],'dynamic alias'),
        ('static',static,'static'),
        ('image-base',static+['-image_base',BASE],'static image'),
        ('segaddr',static+mark+['-segaddr','__PRELINK_TEXT',PLK],'static prelink'),
        ('segment-order',static+reorder,'static order sections permissions'),
        ('original-entry',layout,'missing'),
        ('layout-fixture',entry+layout[2:]+extra+mark,
         'static image prelink sections permissions order alias linkinfo')]
    good,results = True,{}
    for name,args,needs in cases:
        out = work/name
        r = run(ld,'-arch','arm64','-platform_version','ios','16.5',sdkver,
                '-undefined','error',*args,'fixture.o','nonlto.o','-o',out,required=False)
        diag = (r.stderr+r.stdout).decode(errors='replace')
        mentioned = sorted({x for x in args if isinstance(x,str) and x.startswith('-') and x in diag})
        suffix = ' options='+','.join(mentioned) if mentioned else ''
        if needs=='missing':
            ok = (r.returncode>0 and '__start' in diag and not out.exists()
                  and re.search(r'undefined|not found|missing entry',diag,re.I) is not None)
            status = 'EXPECTED_MISSING_ENTRY' if ok else 'ENTRY_NOT_ISOLATED'
        elif r.returncode:
            ok = False
            status = 'OPTION_REJECTED' if re.search(r'unknown (?:option|argument)|unsupported|unrecognized',diag,re.I) else 'LINK_REJECTED'
        else:
            try:
                actual = read_macho(out)
                failed = [field for field in needs.split() if not actual[field]]
                ok = not failed and not diag.strip()
                status = ('MISMATCH='+','.join(failed) if failed else
                          'VERIFIED' if ok else 'SHAPE_ONLY_DIAGNOSTICS')
            except (KeyError,ValueError,struct.error,IndexError,OSError):
                ok,status = False,'OUTPUT_NOT_VALIDATED'
        emit(name,status+suffix)
        results[name] = status
        good = good and ok
    # Optional parser observation only: no arm64e claim on a plain-arm64 target.
    check('-kernel' in eflags and '-kernel' not in layout)
    emit('arm64e-only options NOT TESTED on plain arm64')
    if offline:
        check(results['ordinary']=='VERIFIED' and results['entry-negative']=='EXPECTED_MISSING_ENTRY')
        check(all(results[n]!='VERIFIED' for n in ('alias-list','static','image-base',
                                                 'segaddr','segment-order','layout-fixture')))
        emit('offline controls PASS; Apple ld NOT RUN')
        return 0
    emit('fixture VERIFIED' if good else 'fixture INCOMPLETE','; no XNU link or execution')
    return 0 if good else 1

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--xnu',required=True,type=Path)
    ap.add_argument('--offline-lld',action='store_true')
    a = ap.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix='xnu-ld-',dir='/tmp') as tmp:
            return exercise(a.xnu.absolute(),Path(tmp),a.offline_lld)
    except (OSError,ValueError,sp.SubprocessError,IndexError,TypeError,RuntimeError):
        emit('SETUP_FAILED; no validation')
        return 2

if __name__=='__main__':
    sys.exit(main())
