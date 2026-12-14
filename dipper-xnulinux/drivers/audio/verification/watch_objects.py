#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline, pinned Dipper SDM845 vendor-audio object-only matrix. No link/boot."""
from argparse import ArgumentParser
from pathlib import Path
from hashlib import sha256
import os,sys,tempfile,zipfile,platform,shutil,json,re,struct
P = ArgumentParser(description=__doc__)
for n in ('wifi','source','trim','host','tools','bc'):
    P.add_argument('--'+n,type=lambda s:Path(s).resolve(strict=True),required=True)
a=P.parse_args()
here=Path(__file__).resolve().parent
def check(v,msg):
    if not v: raise ValueError(msg)
def sha(b):return sha256(b).hexdigest()
def digest(p):
    with p.open("rb") as f:
        h=sha256()
        for b in iter(lambda:f.read(1048576),b""): h.update(b)
        return h.hexdigest()
def save(p,v):p.write_text(json.dumps(v,sort_keys=True,indent=2)+'\n')
base=Path.cwd().resolve()
check(not any((d/'.git').exists() for d in (base,*base.parents)),'need an isolated non-repository directory')
check(platform.system()=='Linux' and platform.machine()=='x86_64','wrong host')
os.umask(0o077)
pins={'source-lock.json':'a1970c3161705931184ed7ee73455dc0b69698d2b53f9a14bbe166ae16b4199a',
      'api-lock.json':'53fd363ebc67b6b7eab96b3d847a794ebd7e035f80ad2c3bf18b4b6f3de7d8a4',
      'mi8-audio-watch.patch':'f18b7104da0173cbafc65219ef503e3690afccdd6aac6b058f4e73dc88e213e7'}
for n,v in pins.items(): check(digest(here/n)==v,'input pin: '+n)
patch=here/'mi8-audio-watch.patch'
locks={}
commit='aa8adfe9bf212c6e93238a86980b4024da4f819a'
for f in ['source-lock.json','api-lock.json']:
    t=json.loads((here/f).read_text())
    check(t['commit']==commit and t['repo']=='LineageOS/android_kernel_xiaomi_sdm845','unexpected repo or commit')
    locks.update(t['files'])
check(len(locks)==37,'source locks')
helper_digest='98c3255acf072e94a79ca361e42e1ae69ee4208bca2608efd6c2ea5e0ebca24b'
check(digest(a.wifi)==helper_digest,'helper archive pin')
dest=base/'watch-receipt'
dest.mkdir(mode=0o700)
watch='XNL49_DIPPER_AUDIO_WATCH'
audio=Path('techpack/audio')
targets=('dsp/audio_notifier.o','dsp/audio_pdr.o','ipc/apr.o','asoc/sdm845.o')
new='dsp/mi8_audio_watch.o'
phases=('stock','default','enabled','back_off')
prefix='include $(srctree)/techpack/audio/Makefile\n'
prelude="""ifeq ($(filter $(srctree)/techpack/audio/config/sdm845auto.conf,$(MAKEFILE_LIST)),)
$(error SDM845 vendor configuration missing)
endif
ifneq ($(words $(filter @D@/,$(obj-y))),1)
$(error parent not selecting @D@)
endif
obj-y :=
obj-m :=
include $(srctree)/techpack/audio/@D@/Makefile
$(info MI8A_SELECT:@D@:$(strip $(obj-y)))
"""
checks={'asoc':"""ifneq ($(filter snd-soc-sdm845.o,$(obj-y)),snd-soc-sdm845.o)
$(error missing SDM845 composite)
endif
ifneq ($(strip $(snd-soc-sdm845-objs)),sdm845.o)
$(error SDM845 composite mismatch)
endif
""",'dsp':"""ifneq ($(words $(filter audio_pdr.o audio_notifier.o,$(obj-y))),2)
$(error PDR/notifier not selected)
endif
ifneq ($(words $(filter mi8_audio_watch.o,$(obj-y))),$(if $(filter y,$(CONFIG_XNL49_DIPPER_AUDIO_WATCH)),1,0))
$(error observer membership mismatch)
endif
""",'ipc':"""ifneq ($(words $(filter apr.o,$(obj-y))),1)
$(error APR missing)
endif
"""}
with tempfile.TemporaryDirectory(prefix='.audio4-',dir=base) as temp:
    root=Path(temp)
    check(all(re.fullmatch(r'[/A-Za-z0-9._+-]+',str(p)) for p in (root,a.tools)),'plain paths needed')
    with zipfile.ZipFile(a.wifi) as z:
        for n in ('check49.py','toolchain.json','audit49.py'):
            (root/n).write_bytes(z.read(n))
    check(digest(root/'check49.py')=='0a0302f75ffe8b2fbcc32984e5b9e48193861b3bcbcc06f1441af50a002e3925','helper pin')
    sys.path.insert(0,str(root))
    import check49 as k
    check(digest(a.source)==k.TAR_SHA and digest(a.trim)==k.TRIM_SHA,'source or trim mismatch')
    k.pin_tools(a.tools,a.bc,root)
    src=root/'linux'; src.mkdir()
    out=root/'out-stock';out.mkdir()
    patterns=tuple(p for p in k.PATTERNS if p!='*/drivers/soc/qcom/*')+(
        '*/techpack/audio/*.h','*/techpack/audio/config/sdm845auto.conf',
        '*/kernel/params.c','*/fs/sysfs/file.c',
        '*/techpack/audio/dsp/audio_ssr.c','*/techpack/audio/ipc/apr_v2.c',
        *('*/techpack/audio/'+n[:-1]+'c' for n in targets))
    k.run('tar','--no-same-owner','--no-same-permissions','-xzf',a.source,'--strip-components=1',
          '-C',src,'--wildcards',*patterns)
    for n,v in locks.items():
        check(not (src/n).is_symlink() and digest(src/n)==v,'source lock: '+n)
    check(not (src/'.git').exists() and not (src/'.config').exists(),'not pristine')
    k.stage_trim(src,out,a.trim,a.host)
    cfg0=(out/'.config').read_bytes()
    check(sha(cfg0)==k.CFG_SHA,'v14 config pin')
    req=['ARCH_SDM845','ARM64_4K_PAGES','SOUND','SND','SND_SOC','XNL49_HOST_PROBE','SYSFS','DEBUG_KERNEL']
    check(all(('CONFIG_'+opt+'=y').encode() in cfg0.splitlines() for opt in req),'preconditions')
    check(watch.encode() not in cfg0,'config already contains observer')
    k.run('git','apply','--check','--whitespace=error-all',patch,cwd=src)
    print('PASS 37 source/API pins, config, 8 prerequisites, strict patch preflight',flush=True)
    shims={}
    for d in checks:
        path=src/audio/d/'Kbuild'; rule=prefix+prelude.replace('@D@',d)+checks[d]
        with path.open('x') as f:f.write(rule)
        shims[d]=digest(path)
    rec=dict(scope='Dipper ARM64 4 KiB audio ET_REL only, no final link, boot or hardware result',
             commit=commit,source=k.TAR_SHA,trim=k.TRIM_SHA,host=k.HOST,toolchain=k.TOOLS_SHA,
             helper_archive=helper_digest,bc=k.BC_SHA,pins=pins,inputs_checked=len(locks),prereqs=req,
             shims=shims,flags=list(k.FLAGS),stages={})
    off=('# CONFIG_'+watch+' is not set\n').encode(); on=('CONFIG_'+watch+'=y\n').encode()
    for stage in phases:
        print('BEGIN',stage,flush=True)
        if stage=='default':
            k.run('git','apply','--whitespace=error-all',patch,cwd=src)
            k.run('git','apply','--check','--reverse','--whitespace=error-all',patch,cwd=src)
        if stage!='stock':
            old=out;out=root/('out-'+stage);out.mkdir();shutil.copyfile(old/'.config',out/'.config')
        p=dest/stage;p.mkdir()
        if stage in ['enabled','back_off']:
            k.run(src/'scripts/config','--file',out/'.config','-e' if stage=='enabled' else '-d',watch,cwd=src)
        def make(*ts):
            return k.run('make','-s','-j1','-C',src,'O='+str(out),*k.FLAGS,*ts,cwd=out)
        make('olddefconfig')
        cfg=(out/'.config').read_bytes()
        active=stage=='enabled'
        if stage=='stock':check(cfg==cfg0,'stock config drift')
        else:
            expect=on if active else off
            check(cfg.count(expect)==1 and cfg.replace(expect,b'')==cfg0,'unexpected config delta: '+stage)
            if stage=='default':cfg_off=cfg
            if active:check(cfg==cfg_off.replace(off,on),'toggle drift')
            if stage=='back_off':check(cfg==cfg_off,'off did not restore')
        names=targets+((new,) if active else ())
        stdout=make(*(str(audio/n) for n in names))
        observed={d:[] for d in checks}
        for line in stdout.splitlines():
            m=re.fullmatch(r'MI8A_SELECT:(dsp|ipc|asoc):(.+)',line)
            if m:observed[m[1]].append(m[2].split())
        selections={}
        for d,lists in observed.items():
            check(lists and all(row==lists[0] for row in lists),'Kbuild selection: '+d)
            selections[d]=lists[0]
        for name in names:
            d,n=name.split('/')
            check(selections[d].count('snd-soc-sdm845.o' if d=='asoc' else n)==1,'member '+name)
        check(selections['dsp'].count('mi8_audio_watch.o')==int(active),'unexpected observer count')
        check((out/'.config').read_bytes()==cfg,'post-build config drift')
        check((out/'include/config/kernel.release').read_text().strip()=='4.9.337-perf','release mismatch')
        check({str(o.relative_to(out)) for o in (out/'techpack').rglob('*.o')}==
              {str(audio/n) for n in names},'unexpected audio targets')
        check(not (out/'vmlinux').exists() and not list((out/'arch/arm64/boot').glob('Image*'))
              and not list(out.rglob('*.ko')),'unexpected linked modules/image')
        s=dict(config=sha(cfg),obj_y=selections,observations={d:len(t) for d,t in observed.items()},objects={})
        for name in names:
            obj=out/audio/name;cmd=obj.with_name('.'+obj.name+'.cmd')
            b=obj.read_bytes()
            check(b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',b,16)==(1,183),name+' wrong ELF')
            cc=cmd.read_text().splitlines()[0].split()
            check({'clang','--target=aarch64-linux-gnu','-Werror','-g0'}<=set(cc)
                  and not any(t.startswith('-Wno-error') for t in cc),name+' flags')
            check(any(x=='-include' and cc[i+1].endswith('/techpack/audio/config/sdm845autoconf.h')
                      for i,x in enumerate(cc)),name+' forced header')
            check(all(any(x.startswith('-I') and x.endswith('/techpack/audio/'+q) for x in cc)
                      for q in ['include','include/uapi']),name+' include dirs')
            check(name!='asoc/sdm845.o' or (b'qcom,sdm845-asoc-snd-tavil\0' in b and
                  any('snd_soc_sdm845' in x for x in cc)),'Tavil or composite missing')
            s['objects'][name]=dict(bytes=len(b),sha256=sha(b),command_sha256=digest(cmd),
                           vendor_config=True,forced_header=True,both_include_paths=True,werror=True)
            shutil.copyfile(obj,p/obj.name);shutil.copyfile(cmd,p/cmd.name)
        rec['stages'][stage]=s
        save(p/'stage.json',s)
        print('PASS',stage,'obj-y watch',selections['dsp'].count('mi8_audio_watch.o'),
              '4K ARM64 Werror',[(n,v['sha256'][:12]) for n,v in s['objects'].items()],flush=True)
    k.run('git','apply','--reverse','--check','--whitespace=error-all',patch,cwd=src)
    for d in checks:check(digest(src/audio/d/'Kbuild')==shims[d],'shim drift')
    save(dest/'receipt.json',rec)
    print('PASS 17 object instances. Private receipt and raw objects under watch-receipt.',flush=True)

