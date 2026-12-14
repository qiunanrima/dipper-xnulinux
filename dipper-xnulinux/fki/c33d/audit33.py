#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline consistency checks for the staged source/metadata, no network or kernel execution."""
from hashlib import sha256
from pathlib import Path
import json
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from prepare33 import ARCH, BASE, DIGEST, check, pin, sha
from object33 import CFG, DENY, NAMES, POLICY
from guards33 import PREREQ
from route33 import BOUND, ROUTES, TARGETS
from tools33 import LOCK, DEBS, TOOLS

AIR = {'device_runs':0,'boot_images_packaged':0,'bootloader_changes':0,'xnu_runs':0,
       'android_return_tested':False,'adb_session_tested':False,'linux_kernel_only':True}


def h(val):
    return bool(re.fullmatch('[a-f0-9]{64}',val))


def audit(info,here):
    check(info['facts']==AIR,'unsupported execution claim')
    pin(here/'inputs.json','617fb393559261e17f6e446513851c768cf73817b32fde3f593e9b4c615e1247')
    src=info['source']
    gen=src['generated']
    check(len(gen)==14 and sha256(''.join(f'{v}  {k}\n' for k,v in sorted(gen.items())).encode()).hexdigest()
          == DIGEST,'not production V1')
    check(src['vendor']==BASE and src['patch']==sha(here/'board33.patch')==
          '21443a2dc113d2f3ae07edf796f3345b353f6c335bd35c8773956bf48c8a70e8','vendor baseline')
    check(src['C29']=='44928516cc60287e7b1a9dae485211b89b438cc6a2300c086564e4343908b121' and
          src['C30S']=='f98fba347813cad15821bc08bcc23bd9e35ede7e8769f00e28811636b7802a09','source ancestry')
    check(src['applied']=={'drivers/Kconfig':'bbdc5ed9daf43a8e6134f307127584076382c427f88da6807be4276ca45adde9',
          'drivers/Makefile':'3d654c596148df67e4e21f871025d61f30ed7f4e778aabde25ea18194d394b6d'},'board changes')
    target=info['target']
    check(target['source_revision']=='aa8adfe9bf212c6e93238a86980b4024da4f819a' and
          target['dipper_tar']=='fe138f99d9a9f9a9419ba72bf1e733f07574f2bf084688a4251e650cdedd5dca' and
          target['archive_digests']=={k:v[-1] for k,v in ARCH.items()} and
          target['config_delta']=='CONFIG_XNL49_DIPPER_FKI_DIAG' and target['enabled_keys']==sorted(POLICY) and
          target['full_extra']==['KCFLAGS=-g0','KAFLAGS=-g0'] and target['llvm']=='19.1.7' and
          target['gcc_aux']=='7.5.0' and target['kernel']=='4.9.337-perf' and target['pages']==4096 and
          target['va']==39, 'wrong target')
    pin(here/'toolchain.json','cd1abb404de741db146b02e0429c11048d97861c25373fb25fd6b81b8e2c9ce2')
    tools=json.loads((here/'toolchain.json').read_text())
    check(set(tools['inputs'])==set(LOCK)|{k+'.deb' for k in DEBS} and
          all(tools['inputs'][k]['sha256']==v for k,v in LOCK.items()) and
          len(tools['signed_debian_release'])==3 and set(tools['isolated_executables'])==set(TOOLS),
          'toolchain metadata')
    dt=info['dt']
    sha_list=dt['sha256']
    check(len(sha_list)==len(set(sha_list.values()))==24 and
          sha256(''.join(f'{v}  {k}\n' for k,v in sorted(sha_list.items())).encode()).hexdigest()==
          '81aa45370395e66df5c88f9a32c50b6fa2faed23b8d98649daeb2283cfae9342','DTB list')
    boards=dt['dipper']
    check(len(boards)==12 and set(boards)=={k for k in sha_list if k.startswith('dipper-')} and
          {(x['revision'],x['board']) for x in boards.values()}=={(r,n) for n in range(50,56) for r in (131072,131073)},
          'Dipper matrix')
    check(all(x['usb']==[[0,True,'unspecified','high-speed'],[1,False,'host','high-speed']] and
              x['pshold'] and x['ramoops'] for x in boards.values()),'Dipper bindings')
    expect={k:'invisible' for k in PREREQ}
    expect.update({'as-module':'n','default':'n','disabled':'n','opt-in':'y'})
    check(info['guards']['isolated_kconfig_cases']==expect and
          len(set(info['guards']['rejected_metadata_inputs']))==16,'gate cases')
    check(info['builtin_ramdisk']=={'packed_bytes':132, 'raw_bytes':512,
          'packed_sha256':'4aaf0d7cb81f3f53cea09ca38148e0054f5d3b530031788ddc196e154538ae04',
          'paths':['dev','dev/console','root'],'regular_files':0,'linked_image':True},
          'not the default initramfs')
    for stem,(digest,names,_) in ROUTES.items():
        a=info['strict_vendor_objects'][stem]
        b=info['vendor_objects'][stem]
        check(a['source']==b['source']==digest and a['symbols']==b['symbols']==names and
              a['reference']==b['reference']==TARGETS.get(stem) and
              a['relocations']==b['relocations'] and bool(a['relocations'])==(stem in TARGETS) and
              all(h(x['text']) and h(x['object']) for x in (a,b)),'driver proof '+stem)
    strict=info['strict']
    comp=info['diagnostic']
    check(strict['default_archive_bytes']==8 and strict['debug'] and not comp['debug'],'debug variants')
    for item in ('config','global_definitions','host_references','hostcall_edges','denial_words','late_initcall_relocations'):
        check(strict[item]==comp[item],'changed diagnostic: '+item)
    check(comp['config']==CFG['on'] and comp['global_definitions']==sorted(NAMES) and
          len(set(comp['host_references']))==27 and comp['denial_words']==DENY and
          comp['late_initcall_relocations']==1,'object proof')
    for name,expected in [('host_references','8e78f735d381203caa06af01d00c72e9584f53a0db06a6ec42d8e12355d30396'),
                          ('hostcall_edges','d2ffef31664d74f02d37da72225be9377a3ce2dec9ece68b467c1ff25c4db89a')]:
        encoded=json.dumps(comp[name],sort_keys=True,separators=(',',':')).encode()
        check(sha256(encoded).hexdigest()==expected,'changed host inventory '+name)
    sup=comp['hostcall_edges']['supervisor']
    check(sup['fki49_worker_gate']==sup['fki49_worker_checkpoint']==sup['fki49_drain_console']==2 and
          sup['r49_builtin_check']==sup['fki_thread_stop']==1 and
          comp['hostcall_edges']['drain']['fki49_hostcall_v8']==1,'supervisor wiring')
    both=info['allocations']
    check(both['strict']['alloc']==both['compact']['alloc'] and
          set(both['different_instruction_bytes'])>={'.text','.init.text'},'object layout')
    for variant,record in (('strict',strict), ('compact',comp)):
        attached=both[variant]
        check(attached['sum']==sum(attached['alloc'].values())>0 and attached['hash']==record['object_sha256'] and
              attached['bytes']==record['object_bytes'],'ELF layout proof')
    v=info['builds']
    check(set(v)=={'stock','default','on','return-off'},'build matrix')
    for stage,obj in v.items():
        on=stage=='on'
        img=obj['image']
        link=obj['link']
        check(obj['config']==img['ikconfig']==CFG['default' if stage=='return-off' else stage],
              'configuration mismatch '+stage)
        check(len(img['dt_order'])==24 and set(img['dt_order'])==set(sha_list)
              and img['dt_order']==v['stock']['image']['dt_order'] and
              img['arm64_flags']&7==2 and img['text_offset']%4096==0 and img['arm64_size']>=img['raw_bytes']
              and img['diagnostic_markers']==(3 if on else 0) and img['bytes']>img['gz_bytes']>0
              and all(h(img[k]) for k in ['raw','gzip','appended']), 'arm64 Image or FDT '+stage)
        check(h(link['name_set']) and set(link['sections'])=={'.text','.init.text','.rodata','.data'} and
              all(h(x) for x in link['sections'].values()),'malformed ELF metadata '+stage)
        check(link['board_names']==sorted(BOUND) and link['global_names']==(sorted(NAMES) if on else []) and
              link['exports']==0 and h(link['vmlinux']) and h(link['map']),'link proof '+stage)
        check(('initcall' in link)==on and ('denial_words' in link)==on,'diagnostic enabled in wrong state')
        if on:
            check(link['denial_words']==DENY and
                  (link['initcall']['stored_target'] or link['initcall']['relative_relocations']==1),
                  'final initcall or refusal mismatch')
    check(v['stock']['link']['name_set']==v['default']['link']['name_set']!=v['on']['link']['name_set'],
          'unexpected whole-kernel symbol count or names')
    check(len({e['image']['bytes']-e['image']['gz_bytes'] for e in v.values()})==1,
          'appended FDT length drift')
    check(v['on']['image']['raw']!=v['default']['image']['raw'],'enabled image unchanged')
    check(v['return-off']==v['default'],'off round-trip changed')
    return True


if __name__=='__main__':
    here=Path(__file__).resolve().parent
    target=Path(sys.argv[1]) if len(sys.argv)>1 else here/'result.json'
    audit(json.loads(target.read_text()),here)
    print('PASS reviewed C33D metadata only: 4 builds, DT/USB/reset, refusal, off round-trip; no boot claim')
