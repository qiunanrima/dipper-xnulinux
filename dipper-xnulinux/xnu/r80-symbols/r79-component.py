#!/usr/bin/env python3
"""Offline-only single-TU GNU11 component diagnostic variant of standalone AFK consumer -c compatibility. No kernel link or execution.
Usage: python3 -IB r79.py REF_JSON C33D_O B57_ARCHIVE AFK_SUBSET
AFK_SUBSET must contain pinned upstream public sources under their original names.
"""
from pathlib import Path
import hashlib,io,json,os,re,shlex,shutil,subprocess,sys,tempfile,zipfile
def require(ok,msg):
    if not ok: raise ValueError(msg)
def digest(b): return hashlib.sha256(b).hexdigest()
def read(p):
    require(p.is_file() and not p.is_symlink(),p.name+' not regular')
    return p.read_bytes()
def pin(p,h):
    b=read(p)
    require(digest(b)==h,p.name+' hash mismatch')
    return b
def audit(b,base):
    import struct,collections
    def unpack(fmt,loc):
        return struct.unpack_from('<'+fmt,b,loc)
    def st(off,n):
        start=off+n
        name=b[start:b.index(0,start)].decode('ascii')
        require(not name or re.fullmatch(r'[\x21-\x7e]{1,196}',name),'invalid ELFSYM')
        return name
    so=unpack('Q',40)[0]; size,count,shstr=unpack('HHH',58)
    require(size==64 and shstr<count and so+count*size<=len(b),'sections')
    sections=[unpack('IIQQQQIIQQ',so+i*size) for i in range(count)]
    sn=[st(sections[shstr][4],h[0]) for h in sections]
    table=sections[sn.index('.symtab')]
    require(table[9]==24 and table[1]==2,'symtab')
    strbase=sections[table[6]][4]
    sym=[]
    for pos in range(table[4],table[4]+table[5],24):
        n,i,v,s,o,z=unpack('IBBHQQ',pos)
        sym.append((st(strbase,n),i,s,o,z))
    wanted=[r for r in sym if r[0]=='xnu_init' and (r[1]&15)==2]
    require(len(wanted)==1,'xnu_init FUNC')
    _,_,section,start,length=wanted[0]
    require(sn[section]=='.init.text' and length,'xnu_init section')
    calls=[];initializers=[]
    for slot,sec in enumerate(sections):
        if sec[1]!=4:continue
        target=sec[7]
        require(sec[9]==24 and sec[6]==sn.index('.symtab'),'rela')
        for pos in range(sec[4],sec[4]+sec[5],24):
            offset,info,addend=unpack('QQq',pos)
            name,stype,shndx,symoff,symbytes=sym[info>>32]
            rtype=info&0xffffffff
            if target==section and start<=offset<start+length and rtype==283:
                require(offset%4==0 and offset+4<=sections[section][5],'arm64 position')
                insn=unpack('I',sections[section][4]+offset)[0]
                require(insn>>26==0b100101,'not BL')
                if name.startswith('fki_') and shndx==0:
                    calls.append((offset,name,addend))
            if sn[target]=='.initcall6.init' and rtype==257:
                initializers.append(shndx==section and symoff+addend==start)
    calls.sort()
    counts=collections.Counter(n for _,n,a in calls)
    undef=sorted({s[0] for s in sym if s[1]>>4 in (1,2) and s[2]==0 and s[0]})
    require(all(re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_.$]{0,160}',n) for n in undef),'nonstandard identifier')
    fki={n for n in undef if n.startswith('fki_')}
    names=subprocess.check_output(['llvm-nm','--defined-only','--extern-only','--format=posix',str(base)],
                                   stdin=subprocess.DEVNULL,timeout=15).decode()
    existing={s.split()[0] for s in names.splitlines() if s.strip()}
    return dict(init6_points_to_real_xnu_init=initializers==[True],
                has_xnu_init_function=True, initcall6_relocations=len(initializers),
                init_fki_bl={k:counts[k] for k in sorted(counts)},init_wait_exact=[v for v in calls if v[1]=='fki_random_wait' and v[2]==0]!=[],
                fki_undefined=sorted(fki),other_undefined=sorted(set(undef)-fki),
                diagnostic_names_only=sorted(fki & existing),not_in_diagnostic_by_name=sorted(fki-existing),
                weak_undefined=sorted(s[0] for s in sym if s[1]>>4==2 and s[2]==0 and s[0]))

def main(index,out,archive,afk):
    ref=json.loads(pin(index,'5db7b3590bf8ac0531647294653a9fbd300e8957dc25d8e4e8d54629fa0883be'))
    require(ref['sha']=='86cd8e53fa486995955ea5b564d11f0d4c0f7ff5','AFK revision')
    tree={e['path']:e for e in ref['tree']}
    files=['xnu-ko/'+n for n in ('xnu_main.c','Makefile','adt.h','macho.h','world.h','xrt.h')]
    files+=['fki-ko/fki.h','xnu-patches/include/linux64_abi.h']
    inputs={}
    for path in files:
        b=read(afk/path); entry=tree[path]
        require((entry['type'],entry['size'],entry['sha'])==('blob',len(b),hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()),path+' blob mismatch')
        inputs[path]=digest(b)
    require(inputs['xnu-ko/xnu_main.c']=='2c28f1d7196de2166f8aa9fcd53d66f101ca588a73ad87549c5cfcf96bf36b54','actual consumer')
    require(b'xnu-y := xnu_main.o macho.o adt.o world.o' in read(afk/'xnu-ko/Makefile').splitlines(),'component names')
    with zipfile.ZipFile(io.BytesIO(pin(archive,'10593c82fb7c84ed69a929e1187bd2f32195be52437b7783643a1c68377dbc0d'))) as z:
        p=json.loads(z.read('reference57.json'))
    src=(out/'source').resolve(strict=True)
    dep=Path('drivers/dipper_fki49')
    for base,entries in [(src,p['linux']),(out,p['inputs']),(out/dep,p['c33d'])]:
        for n,h in entries.items(): pin(base/n,h)
    pin(src/'scripts/Makefile.lib','79eaf41f3e25ffe6a287edbd7b7762a97416fbd238721851f5a4907ac76ae388')
    pin(src/'include/linux/module.h','00a1a9db0c9114d496e40c6549ad0ef20db13206f3a694acb7a170ed66bcaa87')
    cfg=pin(out/'.config','8870d155af2745a0e3ad9ea3f57d5050c29795b9e25963795f521e5aeba20975')
    for v in [b'CONFIG_ARM64_4K_PAGES=y',b'CONFIG_XNL49_DIPPER_FKI_DIAG=y']: require(v in cfg.splitlines(),'board cfg')
    for tool in ('clang','llvm-nm','llvm-readelf'): pin(Path(shutil.which(tool)).resolve(),p['tools'][tool])
    t=Path(shutil.which('clang')).resolve().parents[5]
    a=shlex.split(read(out/dep/'.supervisor.o.cmd').decode().splitlines()[0].split(' := ',1)[1])
    normalized=[v.replace(str(src),'@SOURCE@').replace(str(t),'@TOOLCHAIN@') for v in a]
    require(normalized==p['recipe']['supervisor.o'] and a[0]=='clang','board recipe')
    require('-Werror' in a and '-DMODULE' not in a and '-std=gnu89' in a and '--target=aarch64-linux-gnu' in a,'C33D')
    require(a[1].startswith('-Wp,-MD,') and a[-4:-2]==['-c','-o'],'recipe shape')
    require(a[-6:-4]==['-DKBUILD_BASENAME="supervisor"','-DKBUILD_MODNAME="fki49_builtin"'],'identity')
    summary={'sha256':inputs,'reference':ref['sha'],'cfg':digest(cfg),'clang':p['tools']['clang'],
             'mode':'C33D builtin -std=gnu11 -Werror, actual xnu_main.c, no module or link','report_limit':512,'component_style_optout':'-Wno-declaration-after-statement','runtime':False}
    with tempfile.TemporaryDirectory(prefix='r79.') as tmp:
        tmp=Path(tmp);work=tmp/'public'
        for path in files:
            (work/path).parent.mkdir(parents=True,exist_ok=True)
            (work/path).write_bytes(pin(afk/path,inputs[path]))
        obj=tmp/'xnu_main.o'; dfile=tmp/'xnu_main.d'
        a[1]='-Wp,-MD,'+str(dfile)
        a[-6:-4]=['-DKBUILD_BASENAME="xnu_main"','-DKBUILD_MODNAME="xnu"']
        a[-2:]=[str(obj),str(work/'xnu-ko/xnu_main.c')]
        before=a.copy()
        require(a.count('-std=gnu89')==1 and '-Wdeclaration-after-statement' in a,'stock language settings')
        a[a.index('-std=gnu89')]='-std=gnu11'
        require([(o,n) for o,n in zip(before,a) if o!=n]==[('-std=gnu89','-std=gnu11')],'only gnu dialect')
        a.insert(1,'-ferror-limit=512')  # diagnostics output only; no warning or check disabled
        style='-Wno-declaration-after-statement'
        require(read(afk/'xnu-ko/Makefile').decode().splitlines()[4]=='ccflags-y += '+style,'AFK style flag')
        a.insert(-4,style)
        require(a.count(style)==1 and '-Werror' in a and '-Wno-gcc-compat' not in a,'diagnostics')
        cp=subprocess.run(a,cwd=out,stdin=subprocess.DEVNULL,capture_output=True,timeout=60,env=dict(os.environ,LC_ALL='C'))
        issues=[]
        for raw in cp.stderr.decode(errors='replace').splitlines():
            m=re.match(r'^(.+?):(\d+):(\d+): (fatal error|error|warning): (.*)$',raw)
            if m:
                name,line,col,kind,desc=m.groups()
                if '/' in desc or '\\' in desc or len(desc)>360: desc='redacted sha256:'+digest(desc.encode())
                issues.append([Path(name).name,int(line),int(col),kind,desc])
        summary.update(rc=cp.returncode,object=obj.exists(),diagnostics=issues,clipped='too many errors emitted' in cp.stderr.decode(errors='replace'))
        if dfile.exists():
            paths=set((out/Path(s)).resolve(strict=True) for s in shlex.split(dfile.read_text().replace('\\\n',' ').split(':',1)[1]))
            used=[]
            for file in paths:
                for prefix,tag in [(work,'afk'),(out,'out'),(src,'src'),(t,'tool')]:
                    if file.is_relative_to(prefix):
                        used.append((tag+'/'+file.relative_to(prefix).as_posix(),digest(file.read_bytes())));break
                else: raise ValueError('unaccounted dependency')
            require(all(('afk/'+s,h) in used for s,h in inputs.items() if not s.endswith('Makefile')),'upstream direct closure')
            summary.update(deps=len(used),deps_digest=digest(json.dumps(sorted(used),separators=(',',':')).encode()))
        require(summary.get('deps')==315 and summary.get('deps_digest')=='466f11032021591e31a5a0e558fd62bd0358b74e897dc1f2c4f4102b3407c7c5','closure differs')
        if cp.returncode:
            require(issues and not obj.exists(),'unknown compiler failure')
        else:
            b=read(obj)
            require(b[:6]==b'\x7fELF\x02\x01' and b[16:20]==b'\x01\x00\xb7\x00','not AArch64 ET_REL')
            def readout(*cmd):
                return subprocess.check_output([*cmd,str(obj)],stdin=subprocess.DEVNULL,timeout=15).decode()
            r=readout('llvm-readelf','-Wr')
            sy=readout('llvm-nm','--format=posix')
            u=sorted(t.split()[0] for t in sy.splitlines() if t.split()[1]=='U')
            summary.update(sha256_obj=digest(b),undefined=u,init6='__initcall_xnu_init6' in sy,
                           wait_calls=len(re.findall(r'R_AARCH64_CALL26[^\n]*\bfki_random_wait\b',r)))
            try:
                summary['audit']=audit(b,out/dep/'fki49_builtin.o')
            except Exception:
                with open('r79-for-audit.o','xb') as dst: dst.write(b)
                raise
    print(json.dumps(summary,sort_keys=True,indent=2))
if __name__=='__main__':
    require(len(sys.argv)==5,'REF_JSON C33D_O B57_ARCHIVE AFK_SUBSET')
    main(*(Path(v).resolve(strict=True) for v in sys.argv[1:]))

