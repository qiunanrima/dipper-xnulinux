#!/usr/bin/env python3
"""Names only; do not call a consumer, provider, linker, or guest.
Usage: python3 -IB r80-map.py R80_JSON C33D_O AFK_ROOT >imports80.tsv
"""
from pathlib import Path
import hashlib,json,re,shutil,subprocess,sys
def must(c,msg):
    if not c: raise ValueError(msg)
def pin(p,h):
    b=p.read_bytes()
    must(hashlib.sha256(b).hexdigest()==h,p.name+' mismatch')
    return b
def main(result,out,ref):
    r=json.loads(result.read_bytes())
    must(r['rc']==0 and not r['diagnostics'] and r['object'] and not r['runtime'],'not a successful object-only check')
    must(r['reference']=='86cd8e53fa486995955ea5b564d11f0d4c0f7ff5' and r['deps']==315 and r['deps_digest']=='466f11032021591e31a5a0e558fd62bd0358b74e897dc1f2c4f4102b3407c7c5','AFK inputs')
    must(r['init6'] and r['wait_calls']==1 and r['audit']['init6_points_to_real_xnu_init'] and r['audit']['init_wait_exact'],'real consumer entry')
    a=r['audit']
    f=set(a['fki_undefined']);u=set(r['undefined'])
    must(len(f)==80 and len(u)==104 and not a['weak_undefined'] and u-f==set(a['other_undefined']),'consumer symbols')
    nm=Path(shutil.which('llvm-nm')).resolve()
    pin(nm,'ed2427f2e14ac235a12fc3ca878f3621dd347e1e0dba7a316824f4d2a5e78403')
    src=(out/'source').resolve(strict=True)
    group=Path('drivers/dipper_fki49')
    cfg=pin(out/'.config','8870d155af2745a0e3ad9ea3f57d5050c29795b9e25963795f521e5aeba20975')
    must(b'CONFIG_XNL49_DIPPER_FKI_DIAG=y' in cfg.splitlines(),'not diagnostic')
    for p,h in [('drivers/Makefile','3d654c596148df67e4e21f871025d61f30ed7f4e778aabde25ea18194d394b6d'),
               ('drivers/Kconfig','bbdc5ed9daf43a8e6134f307127584076382c427f88da6807be4276ca45adde9'),
               (group/'Kconfig','896650609d62da93dfb6f205459ea792222500cb3e41d22f405385d045826bba'),
               (group/'Makefile','461aa523e82940a76e770865378ae22ce7ca748a738416e208625e0fceef8dc8'),
               (group/'fki49_port.c','04ca85b4966734f1571eaf157e3c0d01c922414e12312c2b03fb87aef5ffded6'),
               (group/'upstream_selected.inc','91191af87e0ba45f8007af2f1ee0260428d9e906eaba491590983603f2b965ea')]:pin(src/p,h)
    for name,h in [('built-in.o','33945be8dadba307e65861b71f0395f6ebbb3b99364ded9e1c7663dee3652145'),
                   ('fki49_builtin.o','5315e94a7ca8850a47c4b72399d11e46d11f0f6791114cf1002bddf75e064e9d')]:
        obj=out/group/name;pin(obj,h)
        raw=subprocess.check_output([nm,'--defined-only','--extern-only','--format=posix',obj],stdin=subprocess.DEVNULL,timeout=15).decode()
        g={line.split()[0] for line in raw.splitlines() if line.strip()}
        must(len(g)==29 and len(f&g)==17 and sorted(f&g)==a['diagnostic_names_only'] and sorted(f-g)==a['not_in_diagnostic_by_name'],'diagnostic symbol names')
    digest='c9e59195d2857901676de96f8056a25cc26f3ac1265afe425e08535e794875fc'
    head=pin(ref/'fki-ko/fki.h',digest)
    must(head==pin(src/group/'upstream_fki.h',digest),'public prototypes')
    plain=re.sub(r'/\*.*?\*/',lambda m: '\n'*m.group(0).count('\n'),head.decode(),flags=re.S)
    plain=re.sub(r'//.*','',plain)
    names=[(m.group(1),plain[:m.start()].count('\n')+1) for m in re.finditer(r'\b(fki_[A-Za-z0-9_]+)\s*\(',plain)]
    decl=dict(names)
    must(len(names)==len(decl)==84 and set(decl)-f=={'fki_cpu_id','fki_net_pending','fki_phys_peek','fki_region_alloc'},'header names')
    print('symbol\tfki_h_line\txnu_main_o\tC33D_diagnostic_only\tproduction_target\tBL_sites_inside_xnu_init')
    for sym in sorted(f):
        print(sym,decl[sym],'UND_nonweak','NAME_ONLY' if sym in g else 'ABSENT','NOT_LINKED_UNVERIFIED',a['init_fki_bl'].get(sym,0),sep='\t')
if __name__=='__main__':
    must(len(sys.argv)==4,'R80_JSON C33D_O AFK_ROOT')
    main(*(Path(v).resolve(strict=True) for v in sys.argv[1:]))

