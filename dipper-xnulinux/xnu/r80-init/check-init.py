#!/usr/bin/env python3
"""Read-only replay of R80's bounded init contract; no compiler, linker, loading or kernel execution."""
from pathlib import Path
import csv, hashlib, io, json, re, sys
def req(ok,key):
    if not ok: raise ValueError(key)
req(len(sys.argv)==6,'R80_DIR AFK_ROOT C33D_O B66_DIR AFK_COMMON_C')
r,a,o,b,c=[Path(s).resolve(strict=True) for s in sys.argv[1:]]
src=(o/'source').resolve(strict=True)
d='drivers/dipper_fki49/'
roots={'R80':r,'AFK':a,'O':o,'Linux':src,'B66':b}
here=Path(__file__).resolve().parent
raw={}
for k,h in json.loads((here/'inputs.json').read_text()).items():
    group,tail=k.split('/',1)
    p=(c if k=='AFK-common/fki_common.c' else roots[group]/tail)
    data=p.read_bytes()
    req(hashlib.sha256(data).hexdigest()==h,k+' input differs')
    if not k.endswith('.o'):raw[k]=data.decode()
result=json.loads(raw['R80/r79-component-result.json'])
audit=result['audit']
req(result['rc']==0 and result['object'] and not result['runtime'] and result['init6'] and audit['init6_points_to_real_xnu_init'] and audit['init_wait_exact'],'object status')
req(result['reference']=='86cd8e53fa486995955ea5b564d11f0d4c0f7ff5' and result['sha256_obj']=='e46507e3e858bbcb03cdeacd7b4a4f463ca7145b2a01813cbdc4bb13a9c27aa9','revision')
req(not audit['weak_undefined'] and 'macho_load' in audit['other_undefined'],'external helper')
decl=raw['AFK/fki-ko/fki.h']
req(decl==raw['Linux/'+d+'upstream_fki.h'] and '#define FKI_VERSION 5' in decl,'header')
b66=json.loads(raw['B66/src/result66.json'])
req(b66['configuration']==result['cfg'] and b66['strong_candidates']==['fki_blob_get','fki_blob_put','fki_chan_open','fki_random_wait'] and b66['strict_five_term_missing']==['fki_chan_close'] and not b66['admitted'] and not b66['final_link'] and b66['version']==-95 and b66['caps']==0,'B66 role')
req({'CONFIG_ARM64_4K_PAGES=y','CONFIG_XNL49_DIPPER_FKI_DIAG=y','CONFIG_FW_LOADER=y','CONFIG_EXTRA_FIRMWARE=""','CONFIG_INITRAMFS_SOURCE=""','CONFIG_BLK_DEV_INITRD=y','CONFIG_FW_LOADER_USER_HELPER_FALLBACK=y'}<=set(raw['O/.config'].splitlines()),'config')
# Pinned source hashes plus line-local function names check the hand-reviewed source anchors.
def at(k,n,part):
    req(part in raw[k].splitlines()[n-1],k+':'+str(n))
key='AFK/xnu-ko/xnu_main.c'
for n,s in [(169,'CONSOLE_CHAN'),(224,'fki_log'),(2573,'xnu_init'),(2579,'FKI_VERSION'),(2580,'-22'),(2593,'FKI_CAP_PAC'),(2598,'fki_random_wait'),(2599,'err'),(2610,'console_open'),(2632,'fki_blob_get'),(2640,'macho_load'),(2657,'return'),(2660,'xnu_cleanup'),(2666,'xnu_cleanup'),(2669,'module_init'),(2670,'module_exit')]:at(key,n,s)
for f,n,s in [('include/linux/module.h',87,'__initcall'),('include/linux/init.h',209,'device_initcall'),('include/linux/init.h',211,'late_initcall'),('include/asm-generic/vmlinux.lds.h',728,'rootfs'),('include/asm-generic/vmlinux.lds.h',729,'LEVEL(6)'),('include/asm-generic/vmlinux.lds.h',730,'LEVEL(7)'),('arch/arm64/kernel/vmlinux.lds.S',121,'EXIT_CALL'),('init/main.c',861,'do_one_initcall'),('init/main.c',966,'free_initmem'),('init/main.c',974,'run_init_process'),('init/main.c',1037,'do_basic_setup'),('init/main.c',1055,'prepare_namespace'),('init/initramfs.c',680,'rootfs_initcall'),('drivers/base/firmware_class.c',1781,'fs_initcall'),(d+'supervisor.c',108,'late_initcall'),(d+'fki49_port.c',31,'-EOPNOTSUPP'),(d+'fki49_port.c',35,'0'),(d+'readiness49.c',116,'-EOPNOTSUPP')]:at('Linux/'+f,n,s)
# Manually reviewed bounded path; not a full call graph or a runtime oracle.
# Log is emitted via logs/logkv; cleanup calls are outside xnu_init.
rows=[
 ('version',[2579],1,'reject_-95','must_equal_5_else_-22'),
 ('log',[224],6,'diagnostic_pr_info','helper_logs_and_logkv'),
 ('caps',[2591,2592,2593],3,'zero_only','after_param_checks_conditional_capability_gate'),
 ('random_wait',[2598],1,'absent','sleepable_seeded_or_return_errno_no_handles'),
 ('blob_get',[2601,2605,2632],3,'absent','optional_ramdisk_trustcache_then_required_image'),
 ('chan_open',[2608],1,'absent','nonblocking_chan0_mark_only_if_open_succeeds'),
 ('file_open',[2613,2618,2623,2628],4,'absent','optional_inputs_NULL_semantics_differ'),
 ('blob_put',[2560,2561,2562],0,'absent','cleanup_only_for_owned_handles'),
 ('file_close',[2563,2564,2565,2570],0,'absent','cleanup_only_for_owned_handles'),
 ('chan_close',[2569],0,'absent','cleanup_open_console_once_void'),
 ('random',[2649,2651],2,'absent','boundary_after_successful_load_not_wait')]
count={'fki_'+n:k for n,lines,k,diag,condition in rows if k}
req(count==audit['init_fki_bl'],'observed calls')
wanted={'fki_'+t[0] for t in rows}
obs={row['symbol']:row for row in csv.DictReader(io.StringIO(raw['R80/imports80.tsv']),delimiter='\t') if row['symbol'] in wanted}
req(set(obs)==wanted,'prefix imports')
print('symbol','type_only','fki_h_line','source_lines','xnu_init_direct_BL','C33D_diagnostic','B66_separate_fixture','production','precondition_or_scope',sep='\t')
for stem,lines,nb,diag,condition in rows:
    sym='fki_'+stem
    row=obs[sym]
    for loc in lines:at(key,loc,sym+'(')
    req(row['xnu_main_o']=='UND_nonweak' and int(row['BL_sites_inside_xnu_init'])==nb and row['production_target']=='NOT_LINKED_UNVERIFIED',sym)
    req(row['C33D_diagnostic_only']==('ABSENT' if diag=='absent' else 'NAME_ONLY'),sym+' diagnostic')
    proto=decl.splitlines()[int(row['fki_h_line'])-1]
    req(sym+'(' in proto and proto.endswith(';'),sym+' prototype')
    category='candidate_only' if sym in b66['strong_candidates'] else 'missing_in_five' if sym in b66['strict_five_term_missing'] else 'outside_five'
    ret,params=proto[:-2].split(sym+'(')
    types=[re.sub(r'[A-Za-z_][A-Za-z0-9_]*$', '', q).strip() if q.strip()!='void' else 'void' for q in params.split(',')]
    signature=ret.strip()+'('+', '.join(types)+')'
    print(sym,signature,row['fki_h_line'],','.join(map(str,lines)),nb,diag,category,'not_linked_unverified',condition,sep='\t')
