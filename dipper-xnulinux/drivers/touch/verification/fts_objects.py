#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline, pinned Dipper SDM845 FTS V521 object-only matrix. No link/boot."""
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
lockfile=here/'candidate-lock.json'
check(digest(lockfile)=='bd80720377a8c09e9ce0d580fb7c5742e0e91247c713d2a128f05b97802b0b15','lock checksum')
lock=json.loads(lockfile.read_text())
check(lock['upstream']=='LineageOS/android_kernel_xiaomi_sdm845@aa8adfe9bf212c6e93238a86980b4024da4f819a','repo')
patch=here/'0001-dipper-fts-init-status.patch'
check(digest(patch)==lock['patchSha']=='e227be3431528e40eb32d2f56af53d1b6deea1b340c7228dcb55a6bbdb6b0015','patch pin')
diff=patch.read_text()
leaf=Path('drivers/input/touchscreen/fts_521')
check(re.findall(r'^diff --git a/(\S+) b/(\S+)$',diff,re.M)==[(str(leaf/n),str(leaf/n)) for n in ['Kconfig','fts.c']],'unexpected file')
check(not any(x.startswith('-') and not x.startswith('--- ') for x in diff.splitlines()),'unexpected removals')
check(re.findall(r'^\+\s*fts_init_mark\(info, "stage=([a-z_]+)',diff,re.M)==lock['statusSites'],'wrong marker set')
helper_digest='98c3255acf072e94a79ca361e42e1ae69ee4208bca2608efd6c2ea5e0ebca24b'
check(digest(a.wifi)==helper_digest,'helper archive pin')
dest=base/'fts-receipt'
dest.mkdir(mode=0o700)
watch='TOUCHSCREEN_ST_FTS_V521_INIT_LOG'
phases=('stock','default','enabled','back_off')
with tempfile.TemporaryDirectory(prefix='.fts4-',dir=base) as temp:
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
    # Select only the translation unit and the API headers; no embedded FW or test limits.
    patterns=tuple(p for p in k.PATTERNS if p!='*/drivers/soc/qcom/*')+tuple('*/'+str(leaf/n) for n in ('fts.c','fts.h','fts_lib/*.h'))
    k.run('tar','--no-same-owner','--no-same-permissions','-xzf',a.source,'--strip-components=1',
          '-C',src,'--wildcards',*patterns)
    check(not (src/'.git').exists() and not (src/'.config').exists(),'not pristine')
    for n,h in lock['original'].items():check(digest(src/leaf/n)==h,'source pin: '+n)
    check(not (src/leaf/'fts_fw.h').exists() and not (src/leaf/'fts_limits.h').exists(),'unrequested data')
    check(re.search(r'^#define\s+FW_UPDATE_ON_PROBE\b',(src/leaf/'fts.h').read_text(),re.M),'driver precondition')
    k.stage_trim(src,out,a.trim,a.host)
    cfg0=(out/'.config').read_bytes()
    check(sha(cfg0)==k.CFG_SHA,'v14 config pin')
    req=['ARCH_SDM845','ARM64_4K_PAGES','INPUT','INPUT_TOUCHSCREEN','TOUCHSCREEN_ST_FTS_V521','I2C','PRINTK','DRM','XNL49_HOST_PROBE']
    check(all(('CONFIG_'+opt+'=y').encode() in cfg0.splitlines() for opt in req),'config preconditions')
    check(watch.encode() not in cfg0,'already patched')
    k.run('git','apply','--check','--whitespace=error-all',patch,cwd=src)
    print('PASS 4 original files, v14 config, requirements, patch preflight, automatic FW path not run.',flush=True)
    rec=dict(scope='Dipper ARM64 4 KiB FTS V521 single object only; no link, execution, device or firmware operations.',
             upstream=lock['upstream'],source=k.TAR_SHA,trim=k.TRIM_SHA,host=k.HOST,toolchain=k.TOOLS_SHA,
             helper_archive=helper_digest,bc=k.BC_SHA,patch=digest(patch),lock=digest(lockfile),prereqs=req,
             target=str(leaf/'fts.o'),flags=list(k.FLAGS),stages={},
             original_receipt='ff3dbe1782608f44be3ab5ccbc3dfed5ec2b23b7f7d6a9a58e2f84c10a7a1fba')
    off=('# CONFIG_'+watch+' is not set\n').encode(); on=('CONFIG_'+watch+'=y\n').encode()
    for stage in phases:
        print('BEGIN',stage,flush=True)
        if stage=='default':
            k.run('git','apply','--whitespace=error-all',patch,cwd=src)
            k.run('git','apply','--check','--reverse','--whitespace=error-all',patch,cwd=src)
            check(digest(src/leaf/'fts.c')==lock['candidateSha'],'candidate source mismatch')
            rec['candidate_config_source']=digest(src/leaf/'Kconfig')
            check(all(digest(src/leaf/n)==lock['original'][n] for n in ('fts.h','Makefile')),'non-target file changed')
        if stage!='stock':
            old=out;out=root/('out-'+stage);out.mkdir();shutil.copyfile(old/'.config',out/'.config')
        p=dest/stage;p.mkdir()
        if stage in ['enabled','back_off']:
            k.run(src/'scripts/config','--file',out/'.config','-e' if stage=='enabled' else '-d',watch,cwd=src)
        def make(*ts):
            return k.run('make','-s','-j2','-C',src,'O='+str(out),*k.FLAGS,*ts,cwd=out)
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
        make(str(leaf/'fts.o'))
        check((out/'.config').read_bytes()==cfg,'post-build config drift')
        check((out/'include/config/kernel.release').read_text().strip()=='4.9.337-perf','release mismatch')
        check({str(o.relative_to(out)) for o in (out/'drivers').rglob('*.o')}=={str(leaf/'fts.o')},'unexpected driver target')
        check(not (out/'vmlinux').exists() and not list((out/'arch/arm64/boot').glob('Image*')) and not list(out.rglob('*.ko')),'unexpected linked modules/image')
        path_members=[]
        for d,child in ((leaf.parent.parent,'touchscreen/'),(leaf.parent,'fts_521/'),(leaf,'fts.o')):
            expr='include include/config/auto.conf\ninclude '+str(src/d/'Makefile')+'\n.PHONY: show\nshow:\n\t@printf "%s\\n" "$(obj-y)"\n'
            values=k.run('make','-sf','-','show',cwd=out,data=expr).split()
            check(values.count(child)==1,'not obj-y '+child)
            path_members.append(dict(directory=str(d),sha256=digest(src/d/'Makefile'),entry=child,count=values.count(child)))
        obj=out/leaf/'fts.o';cmd=out/leaf/'.fts.o.cmd'
        b=obj.read_bytes()
        check(b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HH',b,16)==(1,183),'wrong ELF')
        cc=cmd.read_text().splitlines()[0].split()
        check({'clang','--target=aarch64-linux-gnu','-Werror','-g0'}<=set(cc)
              and not any(t.startswith('-Wno-error') for t in cc),'compiler protection mismatch')
        check('fts_fw.h' not in cmd.read_text() and 'fts_limits.h' not in cmd.read_text(),'data included')
        actual=sorted(s.decode() for s in re.findall(rb'fts-init-v1 stage=([a-z_]+)',b))
        if not active:check(b'fts-init-v1' not in b,'log present in off mode')
        check(set(actual)<=set(lock['statusSites']),'unexpected markers')
        s=dict(config=sha(cfg),obj_y=path_members,command_sha256=digest(cmd),sha256=sha(b),size=len(b),
               fts_source_sha256=digest(src/leaf/'fts.c'),werror=True,markers=actual)
        rec['stages'][stage]=s
        shutil.copyfile(obj,p/obj.name);shutil.copyfile(cmd,p/cmd.name)
        save(p/'stage.json',s)
        print('PASS',stage,'Kbuild path, 4K AArch64 Werror',len(b),sha(b),'status records',len(actual),flush=True)
    k.run('git','apply','--reverse','--check','--whitespace=error-all',patch,cwd=src)
    k.run('git','apply','--reverse','--whitespace=error-all',patch,cwd=src)
    for n,h in lock['original'].items():check(digest(src/leaf/n)==h,'reverse pin: '+n)
    rec['reverse_restored']=True
    save(dest/'receipt.json',rec)
    print('PASS four isolated fts.o builds, reverse verified',flush=True)

