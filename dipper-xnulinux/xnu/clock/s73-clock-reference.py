import os,sys,hashlib,re,ast,shlex,subprocess as sp,struct
from pathlib import Path as P
H=lambda x:hashlib.sha256(x).hexdigest()
if not __debug__ or len(sys.argv)!=5:
    raise SystemExit("use python3 -I -B SCRIPT X Q Z HELPER (assertions required)")
X,Q,Z,HELPER=map(P,sys.argv[1:5])
assert all(p.is_absolute() for p in (X,Q,Z,HELPER))
assert not P.cwd().is_relative_to(X) and not P.cwd().is_relative_to(Q)
assert not P.cwd().is_relative_to(Z) and not P.cwd().is_relative_to(HELPER.parent)
assert 'clang version 19.1.7' in sp.check_output(['clang','--version'],text=True)
assert H(HELPER.read_bytes())=='1b42afc57e8163582e1c0fcb9418f2a0f27a9ae999e918a5e6050c0519684573'
# The reference recipe provides **only** the fixed flags. Never import or
# execute the build helper, alter an Apple source or manufacture definitions.
vm={a.targets[0].id: a.value.func.value.value.split()
    for a in ast.parse(HELPER.read_bytes()).body if isinstance(a,ast.Assign) and
    isinstance(a.targets[0],ast.Name) and a.targets[0].id in ('TARGET','FLAGS')}
assert len(vm)==2
assert all(not p.is_symlink() for p in X.rglob('*'))
files=sorted(p.relative_to(X) for p in X.rglob('*') if p.is_file())
assert len(files)==4995
dig=hashlib.sha256()
for p in files:
    dig.update(p.as_posix().encode()+b'\0'+hashlib.sha256((X/p).read_bytes()).digest())
assert dig.hexdigest()=='7416d31214cb8928ebf3a9941488cef5705b8fe7376510cd5e44d1f1a1f6c1bb'
assert H((X/'osfmk/kern/clock.c').read_bytes())=='001630fcf2089f7f8df7c39ee79f8ba9279b84aa06ec5d8883b016eb15fdc5b1'
assert H((X/'osfmk/conf/files').read_bytes())=='1e4d676564f5a2cfa6dc2fadd22a034ad9ca4ed267a082e0f4b236f0c2fbe7b6'
assert H((X/'config/Mach.exports').read_bytes())=='96b5c5dc21e684538180edb88a347033b368fb2b99544227e8142f974cbecc42'
for p in (Z/'san').glob('*.h'):
    assert p.is_symlink() and p.resolve().parent.name in ('memory','coverage') and p.resolve().is_relative_to(X/'san')
assert len(list((Z/'san').glob('*.h')))==11
G=Q/'run1/obj/generated'
G2=Q/'run2/obj/generated'
assert len(list(G.rglob("*.h")))==len(list(G2.rglob("*.h")))==111
for f in G.rglob('*.h'):
    assert f.is_file() and not f.is_symlink() and f.read_bytes()==(G2/f.relative_to(G)).read_bytes()
config=(G/'osfmk/Makefile').read_text()
assert config.splitlines().count('clock.o: $(SOURCE_DIR)/osfmk/kern/clock.c')==1
assert config.splitlines().count('rtclock.o: $(SOURCE_DIR)/osfmk/arm/rtclock.c')==1
v,=re.findall(r'(?m)^export[ \t]+CONFIG_DEFINES[ \t]*=(.*)$',config)
flags=shlex.split(v)
assert H(b''.join(s.encode()+b'\0' for s in flags))=='98529fb0fc00804e5f0b66744d9903bee21ba806a7f5d0cad001c1c2d9b4d13e'
assert H((G/'osfmk/meta_features.h').read_bytes())=='17f8534bc237b2c4016250fdbfc1b83ab30e2402880c6efa052b3b7978bea5c7'
assert H((G/'osfmk/mach_assert.h').read_bytes())=='a39983b09d4fab2f28a22ecaa9c8da5d4b991552aa9302967aa300d596ceb179'
print('pinned c54f35ca: tree=4995, stock ios/ARM64/BCM2837/DEVELOPMENT; osfmk config',len(flags),'args; exact verified generated headers',len(list(G.rglob('*.h'))))
paths=[Z,G/'osfmk',G/'pexpert',G/'bsd',*(X/d for d in ('osfmk','pexpert','libkern','bsd','iokit','.','EXTERNAL_HEADERS','osfmk/libsa'))]
cc=['clang',*vm['TARGET'],*vm['FLAGS'],*('-I'+str(p) for p in paths),*flags,
    '-DMACH_KERNEL_PRIVATE=1','-DMACH_KERNEL=1','-include',G/'osfmk/meta_features.h','-Werror','-fno-color-diagnostics']
clock_src=X/'osfmk/kern/clock.c'
rt_src=X/'osfmk/arm/rtclock.c'
compiled=[]
def work(unit,cmd,extra=()):
    assert unit in (clock_src,rt_src)
    assert not extra or (unit==rt_src and len(extra)==1 and extra[0].startswith('-I'))
    if '-c' in cmd:
        compiled.append((unit.name, 'isolated-two-names' if extra else 'stock'))
    r=sp.run([*cc[:1],*extra,*cc[1:],*cmd,unit],capture_output=True,timeout=25)
    err=r.stderr.decode().replace(str(X)+'/','').replace(str(G)+'/','generated/').replace(str(Z)+'/','export/')
    print(unit.name,'comparison' if extra else 'stock',' '.join(cmd),'rc=',r.returncode,'bytes=',len(r.stdout) if '-M' not in cmd else 'path-dependent')
    if err:
        print('\n'.join(s[:190] for s in err.splitlines() if 'error:' in s or 'note:' in s)[:1250])
    return r

def opt(rel,raw,args):
    r=sp.run([rel,*args,'-'],input=raw,capture_output=True,check=True)
    assert not r.stderr
    return r.stdout.decode()
def nlist(raw):
    magic,cpu,sub,ft,ncmds,sizeof,_,_=struct.unpack_from('<8I',raw)
    assert (magic,cpu,sub,ft)==(0xfeedfacf,0x100000c,0,1)
    pos,st,sect,ver=32,None,[None],None
    for _ in range(ncmds):
        cmd,size=struct.unpack_from('<II',raw,pos)
        if cmd==0x19:
            ns=struct.unpack_from('<I',raw,pos+64)[0]
            assert size==72+80*ns and ns<=255
            for j in range(ns):
                name,seg,base,span,off,al,relo,nrel,fl=struct.unpack_from('<16s16sQQIIIII',raw,pos+72+80*j)
                sect.append((name.rstrip(b'\0'),seg.rstrip(b'\0'),base,span,off,al,relo,nrel,fl))
        elif cmd==2:
            assert not st
            st=struct.unpack_from('<4I',raw,pos+8)
        elif cmd==0x32:
            assert not ver
            ver=struct.unpack_from('<2I',raw,pos+8)
        pos+=size
    assert pos==32+sizeof and st and ver==(2,0x100500)
    so,n,sbase,ns=st
    assert pos<=so and so+16*n<=sbase and sbase+ns<=len(raw)
    symbols={}
    for i in range(n):
        no,t,s,d,v=struct.unpack_from('<IBBHQ',raw,so+16*i)
        if t&0xe0 or not t&1:continue
        name=raw[sbase+no:sbase+ns].split(b'\0',1)[0].decode()
        assert name not in symbols
        symbols[name]=(t,s,d,v,i)
    return symbols,sect


assert H((X/'osfmk/arm/pmap/pmap.h').read_bytes())=='228414f8405c12ae2021fbfb1d53c37d7509fa6b7afa97a78ba4a5eef48f2cde'
assert H((X/'osfmk/arm/rtclock.c').read_bytes())=='fe73cdccc1b4e5b952ff28bbe6eb107811f33983a41f0e6528bcde927003154b'
rows=[]
srcfind=re.compile(rb'(?:reserved\s*##|##\s*reserved\b|\breserved\b\s*,\s*1[013]\b|\breserved\d\s*##|\breserved1[013]\b)')
for p in files:
    data=(X/p).read_bytes().replace(b'\\\n',b'')
    if srcfind.search(data):
        for i,l in enumerate(data.splitlines(),1):
            if srcfind.search(l):
                rows.append((p.as_posix(),i,b' '.join(l.split())))
assert rows==[
    ('osfmk/arm/pmap/pmap.h',422,b'bool reserved10;'),
    ('osfmk/arm/pmap/pmap.h',445,b'bool reserved10;'),
    ('osfmk/arm/pmap/pmap.h',448,b'bool reserved11;'),
    ('osfmk/arm/thread.h',161,b'uint64_t reserved10;'),
    ('osfmk/arm/thread.h',164,b'uint64_t reserved11;'),
]
for f in G.rglob('*.h'):assert not srcfind.search(f.read_bytes().replace(b'\\\n',b''))
assert not srcfind.search(b'\n'.join(k.encode() for k in flags))
print('source identifiers: 5 declarations only, 3 pmap + 2 thread. No uses or token-paste matches; generated headers clean.')
assert '__arm64__' not in flags
def ppall(unit,extra=()):
    pp=work(unit,['-E','-P'],extra)
    macros=work(unit,['-E','-dM'],extra)
    assert pp.returncode==macros.returncode==0 and not pp.stderr and not macros.stderr
    m=dict(re.findall(r'^#define +(\w+) *(.*)$',macros.stdout.decode(),re.M))
    assert m['CONFIG_PMAP_PPL']==m['CONFIG_KERNEL_INTEGRITY']==m['CONFIG_SECURE_BSD_ROOT']==m['DEVELOPMENT']==m['MACH_ASSERT']=='1'
    assert m.get('ARM64_BOARD_CONFIG_BCM2837')=='1' and m['__arm64__']=='1' and m.get('HIBERNATION')=='0'
    assert all(k not in m for k in ('__arm64e__','CONFIG_ROSETTA','HAS_APPLE_PAC','HAS_CONTINUOUS_HWCLOCK'))
    return pp.stdout,macros.stdout
def verify_clock():
    text,clock_macros=ppall(clock_src)
    dh=work(clock_src,['-M','-MT','tu.o'])
    assert not dh.returncode and not dh.stderr
    deps=paths_of(dh)
    assert len(deps)==len(set(deps))==349 and deps[0]==clock_src
    assert all(p.is_relative_to(X) or p.is_relative_to(G) for p in deps)
    assert (X/'osfmk/arm/pmap/pmap.h') not in deps
    assert sum(p.is_relative_to(G) for p in deps)==43
    text=text.decode()
    found,=re.findall(r'(?m)^mach_continuous_time\(void\)\s*\{.*?^\}',text,re.S|re.M)
    assert 'mach_absolute_time();' in found and 'OSMemoryBarrier();' in found and 'ml_get_hwclock(' not in found
    print('exact original preprocessor selected sleep+absolute-time')
    c=work(clock_src,['-c','-o','-'])
    assert c.returncode==0 and not c.stderr and c.stdout
    raw=c.stdout
    print('clock.o SHA (in-memory only)',H(raw))
    syms,sections=nlist(raw)
    nm=opt('llvm-nm',raw,['-g','--format=posix']).splitlines()
    assert set(syms)=={z.split()[0] for z in nm}
    clock=syms['_mach_continuous_time']
    assert clock[0]==15 and clock[2]==0 and sections[clock[1]][:2]==(b'__text',b'__TEXT')
    assert syms['_mach_absolute_time'][:4]==(1,0,0,0)
    assert syms['_mach_absolutetime_asleep'][0]==15
    assert '_ml_get_hwclock' not in syms
    print('clock ext defs',sum(bool(t&14) for t,*_ in syms.values()),'undefined',sum(not(t&14) for t,*_ in syms.values()),'weak',sum(bool(s[2]&0xc0) for s in syms.values()))
    print('_mach_continuous_time 0x0f __TEXT,__text desc=0; _mach_absolutetime_asleep defined; _mach_absolute_time und')
    dump=opt('llvm-objdump',raw,['--no-show-raw-insn','--disassemble-symbols=_mach_continuous_time','-r'])
    assert dump.count('ARM64_RELOC_BRANCH26')==1 and re.search(r'\bbl\s+.*\n\s*[a-f0-9]+:\s*ARM64_RELOC_BRANCH26\s+_mach_absolute_time\b',dump)
    assert re.search(r'\bdmb\s+ish\b',dump)
    refs=re.findall(r'ARM64_RELOC_\w+\s+(\S+)',dump)
    assert set(refs)=={'_mach_absolute_time','_mach_absolutetime_asleep'}
    print('exact provider: BL _mach_absolute_time x1, dmb ish; local sleep offset, no second undefined dependency in function.')

    assert (sum(bool(t&14) for t,*_ in syms.values()),sum(not(t&14) for t,*_ in syms.values()),sum(bool(s[2]&0xc0) for s in syms.values()))==(40,51,0)
    return syms
def paths_of(r):
    return [P(s).resolve() for s in r.stdout.decode().replace('\\\n',' ').split()[1:]]
# Do not reassign an ambient translation unit. First compile the real, unchanged
# clock input and verify its edge, then separately prove the stock rtclock error.
clock_symbols=verify_clock()
before,macros_before=ppall(rt_src)
matched=[b' '.join(l.split()) for l in before.splitlines() if srcfind.search(l)]
print(matched)
assert len(matched)==5 and all(re.fullmatch(rb'(?:_Bool|bool|uint64_t) reserved1[01];',x) for x in matched)
assert not srcfind.search(macros_before)
raw=work(rt_src,['-c','-o','-'])
assert raw.returncode==1 and not raw.stdout and raw.stderr.count(b'error:')==1 and b"pmap/pmap.h:445:7: error: duplicate member 'reserved10'" in raw.stderr and b'pmap/pmap.h:422:7: note:' in raw.stderr
print('stock invalid before comparison. No stock layout measured.')

import tempfile
def comparison(where):
    original=X/'osfmk/arm/pmap/pmap.h'
    out=P(where)/'arm/pmap/pmap.h'
    out.parent.mkdir(parents=True)
    old=original.read_bytes()
    rows=old.splitlines(keepends=True)
    for line,fromname,toname in ((445,b'reserved10',b'reserved11'),(448,b'reserved11',b'reserved13')):
        assert rows[line-1]==b'\tbool '+fromname+b';\n'
        rows[line-1]=rows[line-1].replace(fromname,toname)
    new=b''.join(rows)
    assert H(new)=='155e07f5e3cef2cbe466d5fc56b3ab8235580f18142e316cf3b9a3b5b6f5e3d8'
    assert len(old)==len(new) and sum(i!=j for i,j in zip(old,new))==2
    out.write_bytes(new)
    extra=['-I'+str(where)]
    stockdeps=work(rt_src,['-M','-MT','tu.o'])
    newdeps=work(rt_src,['-M','-MT','tu.o'],extra)
    assert stockdeps.returncode==newdeps.returncode==0 and not stockdeps.stderr and not newdeps.stderr
    d0,d1=paths_of(stockdeps),paths_of(newdeps)
    assert d0[0]==d1[0]==rt_src and len(d0)==len(d1)==326 and all(p.is_relative_to(X) or p.is_relative_to(G) for p in d0)
    assert [(o,n) for o,n in zip(d0,d1) if o!=n]==[(original,out)]
    print('verified same 325 headers except one pinned pmap header in the isolated comparison only')
    after,macros_after=ppall(rt_src,extra)
    assert macros_before==macros_after
    a,b=before.splitlines(keepends=True),after.splitlines(keepends=True)
    assert len(a)==len(b) and len(before)==len(after)
    diffs=[i for i in range(len(a)) if a[i]!=b[i]]
    assert len(diffs)==2 and sum(i!=j for i,j in zip(before,after))==2
    for i,oldname,newname in zip(diffs,[b'reserved10',b'reserved11'],[b'reserved11',b'reserved13']):
        assert a[i].strip()==b'_Bool '+oldname+b';'
        assert a[i].replace(oldname,newname)==b[i]
    def normalize(text):
        p,=re.findall(rb'(?sm)^struct pmap\s*\{(.*?)^\};',text)
        assert len(re.findall(rb'\breserved1[013]\b',p))==3
        return text.replace(p,re.sub(rb'\breserved1[013]\b',b'reservedXX',p))
    assert normalize(before)==normalize(after)
    print('two changed identifier bytes ONLY, no changed macro. PP masked_SHA256='+H(normalize(after))+' macros_SHA256='+H(macros_after))
    layout=b'''
_Static_assert(__builtin_offsetof(struct pmap, reserved10)==214, "first");
_Static_assert(__builtin_offsetof(struct pmap, reserved11)==221, "second");
_Static_assert(__builtin_offsetof(struct pmap, reserved13)==222, "third");
_Static_assert(__builtin_offsetof(struct pmap, type)==223, "type");
_Static_assert(sizeof(struct pmap)==224, "size");
_Static_assert(__alignof__(struct pmap)==8, "align");
'''
    x=sp.run([*cc[:1],*extra,*cc[1:],'-include',rt_src,'-fsyntax-only','-x','c','-'],input=layout,capture_output=True,timeout=25)
    if x.returncode:print([e.split('error:')[-1].strip()[:75] for e in x.stderr.decode().splitlines() if 'error:' in e][:2])
    assert not x.returncode and not x.stderr
    print('comparison layout only offsets=214/221/222/type:223 size=224 align=8, stock invalid not measured')
    # Exactly one clean compile of this comparison TU. No linking, no execution.
    cmp_obj=work(rt_src,['-c','-o','-'],extra)
    assert cmp_obj.returncode==0 and cmp_obj.stdout and not cmp_obj.stderr
    rt=cmp_obj.stdout
    sym,sections=nlist(rt)
    name='_mach_absolute_time'
    typ,sect,flags,value,ordinal=sym[name]
    assert typ==0x0f and flags==0 and sections[sect][:2]==(b'__text',b'__TEXT')
    assert sym['_ml_get_timebase'][:4]==(1,0,0,0)
    nm=opt('llvm-nm',rt,['-g','--format=posix']).splitlines()
    assert set(sym)=={z.split()[0] for z in nm}
    assert any(z.startswith(name+' T ') for z in nm)
    und={k for k,row in sym.items() if not row[0]&14}
    defs=set(sym)-und
    assert not any(row[2]&0xc0 for row in sym.values())
    print('comparison rtclock.o strong text _mach_absolute_time 0x0f desc=0; in-memory bytes', len(rt), 'SHA256',H(rt))
    print('rtclock external defs',len(defs),'undefined',len(und),'weak=0')
    print('rtclock undefined only:',','.join(sorted(und)))
    output=opt('llvm-objdump',rt,['--no-show-raw-insn','--disassemble-symbols=_mach_absolute_time','-r'])
    refs=set(re.findall(r'ARM64_RELOC_\w+\s+(\S+)',output))
    print('function-specific relocatable undefined', sorted(refs&und))
    assert len(defs)==19 and len(und)==26
    assert refs&und=={'_ml_get_timebase','_OSCompareAndSwap64','_panic'}
    branches=re.findall(r'\b(bl|b)\s+.*\n\s*[a-f0-9]+:\s*ARM64_RELOC_BRANCH26\s+(_[A-Za-z0-9_]+)\b',output)
    assert sorted(branches)==sorted([('b','_ml_get_timebase'),('bl','_ml_get_timebase'),('bl','_OSCompareAndSwap64'),('bl','_panic')])
    print('targeted external branch sites',branches)
    assert original.read_bytes()==old and out.read_bytes()==new
    print('Original pmap unchanged; no downstream compile; no hardware, link, firmware or boot')
    return defs,und
with tempfile.TemporaryDirectory(prefix='reserved-slots-',dir=P.cwd()) as isolated:
    rtdefs,rtund=comparison(isolated)

assert compiled==[('clock.c','stock'),('rtclock.c','stock'),('rtclock.c','isolated-two-names')]
assert clock_symbols['_mach_absolute_time'][:4]==(1,0,0,0) and '_mach_absolute_time' in rtdefs
print('Verified compiler call order and matching reference name (no link):',compiled)

