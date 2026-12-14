#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline board proof for a cached DRM observer, not a boot or a log reader."""
from collections import Counter
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
from zipfile import ZipFile

REV='aa8adfe9bf212c6e93238a86980b4024da4f819a'
TAR='fe138f99d9a9f9a9419ba72bf1e733f07574f2bf084688a4251e650cdedd5dca'
BASE='Mi8-FKI49-C33D-Dipper-4K-board-source'
C33D='72dbe8cb80c8ddc60e7a319b3fd38332da634913f3d33a0dcb7ef358e8caa62a'
HELP={'dt33.py':'64151b172604616ea6b91ca944988085c738b30b18c80c85f56df73dda657e09',
      'prepare33.py':'0091a68efaa2aa49e2c51572944be19f62e28ff968ce6d24cc8ae0850d4e535c'}
COMMON='drivers/gpu/drm/'
MSM=COMMON+'msm/'
SYSFS=COMMON+'drm_sysfs'
PST='fs/pstore/'
SOURCES={
'arch/arm64/boot/dts/qcom/sdm845-xiaomi-common.dtsi':[
    'compatible = "ramoops";','console-size = <0x40000>;'],
'drivers/of/platform.c':['of_find_compatible_node(node, NULL, "ramoops");',
    'of_platform_device_create(node, NULL, NULL);','arch_initcall_sync(of_platform_default_populate_init);'],
'drivers/base/core.c':['ret = dev_attr->show(dev, dev_attr, buf);'],
'fs/sysfs/file.c':['count = ops->show(kobj, of->kn->priv, buf);'],
'drivers/video/console/Makefile':['obj-$(CONFIG_FRAMEBUFFER_CONSOLE) += fbcon.o'],
MSM+'Makefile':['msm_drm-$(CONFIG_DRM_FBDEV_EMULATION) += msm_fbdev.o'],
MSM+'msm_drv.c':['ret = drm_dev_register(ddev, 0);','ret = kms->funcs->cont_splash_config(kms);',
    'priv->fbdev = msm_fbdev_init(ddev);','drm_kms_helper_poll_init(ddev);','module_init(msm_drm_register);'],
MSM+'sde/sde_kms.c':['connector = sde_connector_init(dev,','DRM_MODE_CONNECTOR_DSI);'],
MSM+'sde/sde_connector.c':['rc = drm_connector_init(dev,','rc = drm_mode_connector_attach_encoder(&c_conn->base, encoder);'],
COMMON+'drm_drv.c':['if (drm_core_check_feature(dev, DRIVER_MODESET))','drm_modeset_register_all(dev);'],
COMMON+'drm_crtc.c':['ret = drm_connector_register_all(dev);'],
COMMON+'drm_connector.c':['{ DRM_MODE_CONNECTOR_DSI, "DSI" }','ida_simple_get(connector_ida, 1, 0, GFP_KERNEL);',
    'ret = drm_sysfs_connector_add(connector);','ret = drm_connector_register(connector);',
    'return "connected";','return "disconnected";','return "unknown";',
    '{ DRM_MODE_DPMS_ON, "On" }','{ DRM_MODE_DPMS_STANDBY, "Standby" }',
    '{ DRM_MODE_DPMS_SUSPEND, "Suspend" }','{ DRM_MODE_DPMS_OFF, "Off" }'],
SYSFS+'.c':['connector->funcs->fill_modes(connector,','status = READ_ONCE(connector->status);',
    'dpms = READ_ONCE(connector->dpms);','enabled = READ_ONCE(connector->encoder);',
    'static DEVICE_ATTR_RW(status);','static DEVICE_ATTR_RO(enabled);','static DEVICE_ATTR_RO(dpms);',
    '"card%d-%s", dev->primary->index,'],
'include/linux/printk.h':['#define CONSOLE_LOGLEVEL_QUIET', '#define CONSOLE_LOGLEVEL_DEFAULT',
    'printk(KERN_ERR pr_fmt(fmt), ##__VA_ARGS__)', 'printk(KERN_INFO pr_fmt(fmt), ##__VA_ARGS__)'],
'include/linux/kern_levels.h':['#define KERN_ERR', '#define KERN_INFO'],
'init/main.c':['console_loglevel = CONSOLE_LOGLEVEL_QUIET;', 'early_param("loglevel", loglevel);',
    'do_one_initcall(*fn);','do_initcall_level(level);','do_basic_setup();'],
'kernel/printk/printk.c':['return (level >= console_loglevel && !ignore_loglevel);',
    'return log_store(facility, level, lflags, 0, dict, dictlen, text, text_len);',
    'printed_len += log_output(facility, level, lflags, dict, dictlen, text, text_len);',
    'suppress_message_printing(level)) {', 'call_console_drivers(level, ext_text, ext_len, text, len);'],
PST+'platform.c':['psinfo->write_buf(PSTORE_TYPE_CONSOLE, 0, &id, 0,',
    'CON_PRINTBUFFER | CON_ENABLED | CON_ANYTIME', 'register_console(&pstore_console);',
    'if (psi->flags & PSTORE_FLAGS_CONSOLE)'],
PST+'ram.c':['*id = i;', '1, id, type, PSTORE_TYPE_CONSOLE, 0);',
    'persistent_ram_write(cxt->cprz, buf, size);',
    'if (reason != KMSG_DUMP_OOPS &&','reason != KMSG_DUMP_PANIC)',
    'persistent_ram_zap(*prz);','parse_size("console-size", pdata->console_size);',
    'cxt->pstore.flags |= PSTORE_FLAGS_CONSOLE;', 'err = pstore_register(&cxt->pstore);',
    'postcore_initcall(ramoops_init);'],
PST+'ram_core.c':['size - sizeof(struct persistent_ram_buffer);','persistent_ram_save_old(prz);'],
PST+'inode.c':['"console-%s-%lld", psname, id);', 'pstore_get_records(0);'],
}
ENABLED='DRM DRM_MSM DRM_MSM_DSI_STAGING SYSFS PROC_FS FB PRINTK PSTORE PSTORE_CONSOLE PSTORE_RAM ARM64_4K_PAGES'.split()
DISABLED='VT FB_MSM FB_SIMPLE DRM_FBDEV_EMULATION SERIAL_MSM_GENI_CONSOLE'.split()
SYMBOLS='''status_show enabled_show dpms_show drm_get_connector_status_name drm_get_dpms_name
drm_sysfs_connector_add drm_connector_register_all drm_modeset_register_all msm_drm_register
pstore_console_write persistent_ram_save_old persistent_ram_write ramoops_probe pstore_register
register_console log_store console_unlock sysfs_kf_seq_show dev_attr_show drm_connector_init
sde_connector_init msm_drm_bind printk vprintk_emit'''.split()
NOTLINKED='msm_fbdev_init drm_fb_helper_init fbcon_init fb_console_init'.split()
ORDER=['__initcall2_start','__initcall_ramoops_init2','__initcall3_start',
       '__initcall_of_platform_default_populate_init3s','__initcall4_start',
       '__initcall6_start','__initcall_drm_core_init6','__initcall_msm_drm_register6',
       '__initcall7_start','__initcall_end']
EDGES={
    MSM+'msm_drv':{'drm_dev_register':1,'drm_kms_helper_poll_init':1},
    MSM+'sde/sde_kms':{'sde_connector_init':4},
    MSM+'sde/sde_connector':{'drm_connector_init':1},
    COMMON+'drm_drv':{'drm_modeset_register_all':1},
    COMMON+'drm_crtc':{'drm_connector_register_all':1},
    COMMON+'drm_connector':{'drm_connector_register':1,'drm_sysfs_connector_add':1},
    SYSFS:{'device_create_with_groups':1,'drm_get_connector_status_name':1,'drm_get_dpms_name':1},
    'drivers/of/platform':{'of_find_compatible_node':1},
    PST+'ram':{'pstore_register':1,'persistent_ram_save_old':1,'persistent_ram_write':4},
    PST+'platform':{'register_console':1,'pstore_mkfile':1},
    PST+'ram_core':{'persistent_ram_save_old':1}}
SHOW={'status':['drm_get_connector_status_name','snprintf'],
      'enabled':['snprintf'], 'dpms':['drm_get_dpms_name','snprintf']}
LAYERS={'kernel_entered':'unverified','drm_cached_state':'synthetic_only','actual_pixels':'unverified',
        'android_survived':'unverified','ramoops_persistence':'unverified'}
GEOMETRY={'area':4194304,'record-size':262144,'console-size':262144,'ftrace-size':262144,
          'pmsg-size':2097152,'ecc-size':0}
SYSCALLS=sorted('__stack_chk_fail __stack_chk_guard close fstat fstatat memcmp openat read snprintf strlen'.split())


def check(x,label):
    if not x:
        raise ValueError(label)


def sha(path):
    check(path.is_file() and not path.is_symlink(),path.name)
    with path.open('rb') as src:
        h=hashlib.sha256()
        for chunk in iter(lambda:src.read(1024*1024),b''):
            h.update(chunk)
        return h.hexdigest()


def pin(path,expected):
    check(sha(path)==expected,'digest: '+path.name)


def source(tar):
    pin(tar,TAR)
    out={}
    with tarfile.open(tar,'r|gz') as t:
        for item in t:
            key=item.name.partition('/')[2]
            if key not in SOURCES:
                continue
            check(item.isfile() and 0 < item.size < 2097152 and key not in out,key)
            data=t.extractfile(item).read()
            text=data.decode('utf-8')
            lines=text.splitlines()
            nums=[]
            for needle in SOURCES[key]:
                match=[i for i,v in enumerate(lines,1) if needle in v]
                check(match,'missing '+key+' : '+needle)
                nums.append(match[0])
            if key==MSM+'msm_drv.c':
                check(nums==sorted(nums),'DRM registration order')
                check('#ifdef CONFIG_DRM_FBDEV_EMULATION\n\tif (fbdev)\n'
                      '\t\tpriv->fbdev = msm_fbdev_init(ddev);\n#endif' in text,'fbdev guard')
            if key=='include/linux/printk.h':
                check([int(lines[n-1].split()[2]) for n in nums[:2]]==[4,7],'loglevel defaults')
            if key=='include/linux/kern_levels.h':
                check([lines[n-1].split()[3] for n in nums]==['"3"','"6"'],'priorities')
            out[key]={'sha256':hashlib.sha256(data).hexdigest(),'lines':nums}
    check(set(out)==set(SOURCES),'missing board source')
    return out


def lines(cmd,path):
    return subprocess.check_output([*cmd,path],text=True).splitlines()


def relocations(obj, code):
    section=''
    text={}
    data={}
    for line in lines(['llvm-readelf','-rW'],obj):
        if line.startswith('Relocation section'):
            section=line.split("'")[1]
            continue
        fields=line.split()
        if len(fields)<7:
            continue
        if section==code and fields[2] in ('R_AARCH64_CALL26','R_AARCH64_JUMP26'):
            text[int(fields[0],16)]=fields[4]
        if section=='.rela.data' and fields[2]=='R_AARCH64_ABS64' and fields[4] in ('.text','.data'):
            data[int(fields[0],16)]=(fields[4],int(fields[6],16))
    return text,data


def bindings(obj, text, data):
    sym={}
    for line in lines(['llvm-nm','-S'],obj):
        fields=line.split()
        if len(fields)==4 and fields[2] in ('t','d'):
            sym[fields[3]]=(int(fields[0],16),int(fields[1],16))
    attrs=sym['connector_dev_attrs'][0]
    proof={}
    for i,(name,expected) in enumerate(SHOW.items()):
        offset,width=sym['dev_attr_'+name]
        start,length=sym[name+'_show']
        check(width==32 and data[attrs+8*i]==('.data',offset)
              and data[offset+16]==('.text',start),'show binding '+name)
        if name=='status':
            check(data[offset+24]==('.text',sym['status_store'][0]),'status also has a store')
        else:
            check(offset+24 not in data,'unexpected store')
        calls=[text[k] for k in sorted(text) if start<=k<start+length]
        check(calls==expected,'unexpected show relocation '+name)
        proof[name]={'direct_calls':calls,'has_store':name=='status'}
    return proof


def assembly(o, ref):
    stock=ref['builds']['default']
    check(stock==ref['builds']['return-off'],'requires off round-trip')
    for name,digest in [('System.map',stock['link']['map']),('vmlinux',stock['link']['vmlinux']),
                        ('.config',stock['config'])]:
        pin(o/name,digest)
    cfg=(o/'.config').read_text().splitlines()
    check(all('CONFIG_'+k+'=y' in cfg for k in ENABLED) and
          all('# CONFIG_'+k+' is not set' in cfg for k in DISABLED),'config')
    check('CONFIG_CMDLINE=""' in cfg and 'CONFIG_LOG_BUF_SHIFT=21' in cfg and
          'CONFIG_FRAMEBUFFER_CONSOLE=y' not in cfg,'unexpected display or log config')
    rows=[line.split() for line in (o/'System.map').read_text().splitlines()]
    counts=Counter(v for _,_,v in rows)
    check(all(counts[v]==1 for v in SYMBOLS+ORDER) and all(not counts[v] for v in NOTLINKED),
          'unexpected linked symbols')
    idx={name:int(x,16) for x,_,name in rows if name in ORDER}
    check(all(idx[a]<idx[b] for a,b in zip(ORDER,ORDER[1:])),'initcall anchor order')
    pair=ref['builds']['on']['link']
    check(pair['initcall']['relative_relocations']==1 and len(pair['global_names'])==29,
          'missing sealed late-init evidence')
    seen={}
    for stem,subset in EDGES.items():
        obj=o/(stem+'.o')
        code='.rela.init.text' if stem=='drivers/of/platform' else '.rela.text'
        text,data=relocations(obj,code)
        counts=Counter(text.values())
        check(all(counts[k]==v for k,v in subset.items()),'missing object edges '+stem)
        seen[stem]={'sha256':sha(obj),'section':code,'selected_edges':subset}
        if stem==SYSFS:
            seen[stem]['bindings']=bindings(obj,text,data)
    return {'checked_build':'return-off','config':stock['config'],'map':stock['link']['map'],
        'vmlinux':stock['link']['vmlinux'],'on_late_init_reference':'C33D sealed metadata only',
        'linked':sorted(SYMBOLS),'absent':sorted(NOTLINKED),'init_order':ORDER,'objects':seen}


def dt_proof(o,ref,reader):
    proof={}
    dt=ref['dt']
    for name in dt['dipper']:
        path=o/'arch/arm64/boot/dts/qcom'/name
        pin(path,dt['sha256'][name])
        tree=reader(path.read_bytes())
        rows=[(k,v) for k,v in tree.items() if b'ramoops' in v.get('compatible',b'').split(b'\0')]
        check(len(rows)==1,'ramoops selector')
        key,entry=rows[0]
        check(key[:2]==('','reserved-memory') and
              all(tree[key[:i]].get('status',b'okay\0') in (b'okay\0',b'ok\0') for i in range(1,len(key)+1)),
              'ramoops location')
        check(len(entry['reg'])==16,'ramoops geometry')
        geometry={'area':int.from_bytes(entry['reg'][-8:],'big')}
        for key in set(GEOMETRY)-{'area'}:
            check(len(entry[key])==4,key)
            geometry[key]=int.from_bytes(entry[key],'big')
        check(geometry==GEOMETRY,'area mismatch')
        cmd=tree[('','chosen')]['bootargs'].decode().strip('\0').split()
        disabled=[x for x in cmd if x in ('quiet','ignore_loglevel') or
                  x.startswith(('loglevel=','pstore.backend='))]
        check(not disabled,'static bootargs changed, inspect separately')
        proof[name]={'sha256':sha(path), 'geometry':geometry,'static_log_overrides_seen':False}
    check(len(proof)==12,'Dipper count')
    return proof


def test_evidence(t):
    results={}
    for name in ('native','sanitized','arm64'):
        row=(t/(name+'.result')).read_text().split()
        results[name]={s.split('=')[0]:int(s.split('=')[1]) for s in row}
    imports=sorted(line.split()[-1] for line in lines(['llvm-nm','-u'],t/'arm64.o') if line.strip())
    check(imports==SYSCALLS,'unexpected AArch64 imports')
    return {'wrapped':results,'direct':json.loads((t/'cross.json').read_text()),
            'arm64_observer_imports':imports,'arm64_observer_sha256':sha(t/'arm64.o')}


def proof(tar,zipfile,o,t):
    pin(zipfile,C33D)
    with tempfile.TemporaryDirectory() as tmp, ZipFile(zipfile) as z:
        # Load only these two privately sealed helpers, by path and content.
        for name,h in HELP.items():
            dst=Path(tmp)/name
            dst.write_bytes(z.read(BASE+'/'+name))
            pin(dst,h)
        spec=importlib.util.spec_from_file_location('dt33',Path(tmp)/'dt33.py')
        mod=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        ref=json.loads(z.read(BASE+'/result.json'))
        check(ref['target']['source_revision']==REV and ref['target']['dipper_tar']==TAR,'C33D target mismatch')
        return {'lineage':REV,'tar':TAR,'c33d':C33D,'source':source(tar),'assembly':assembly(o,ref),
                'dt':dt_proof(o,ref,mod.readtree),'tests':test_evidence(t),'claims':LAYERS}


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for flag in ['tar','c33d','out33','test','save']:
        p.add_argument('--'+flag,type=Path,required=True)
    a=p.parse_args()
    r=proof(a.tar,a.c33d,a.out33,a.test)
    with a.save.open('x') as f:
        f.write(json.dumps(r,sort_keys=True,indent=2)+'\n')
    print('PASS',len(r['source']),'fixed sources,',len(r['assembly']['objects']),'object inventories,',
          len(r['dt']),'Dipper firmware descriptions. No device observation.')
