# SPDX-License-Identifier: GPL-2.0-only
"""Build only a disposable cross-check, reject drift before running."""
import os,sys,json
from pathlib import Path
import link45 as l
import witness as j
import builde as e
from link45 import HERE,check,digest,match

ORDER=('ok','consumer','abort','missing','late','e48','off')

def pin(tree):
    match(HERE/'prior.sha256','c55694bf26d3157f929dbe45550af0d6ca628537a6fae9bce73de746452845c1')
    for row in (HERE/'prior.sha256').read_text().splitlines():
        sha,name=row.split()
        match(HERE/name,sha)
    match(HERE/'observe-build.json','2fcece076f2a323ee41c973fea038385b5c1b23c9f382472e82fb2b068536f92')
    e.pin(tree)

def one(tree,work,variant):
    check(variant in ORDER,'unknown variant')
    pin(tree)
    orig=Path.cwd()
    mode='off' if variant=='off' else 'stop' if variant=='abort' else 'observe'
    d=work/variant
    try:
        j.variant=variant
        record=l.create(tree,d,mode,variant=='consumer')
        if variant=='off':
            check(record['image']==l.BASE and record['supervisor_object']==digest(tree/'out'/l.REL/'supervisor.o'),
                  'baseline did not roll back')
            check(record['elf']==digest(tree/'out/vmlinux') and record['vmlinux_map']==digest(tree/'out/System.map'),
                  'vmlinux differs')
        else:
            record.update(e.verify(tree,d))
        if variant=='e48':
            check(record==json.loads((HERE/'old-e48-builds.json').read_text())['observe'],'E48 drift')
        if variant=='ok':
            check(record==json.loads((HERE/'observe-build.json').read_text()),'J50 changed')
        if variant=='consumer':
            r46=json.loads((HERE/'observe-consumer.json').read_text())
            check(record['consumer_object']==r46['consumer_object'] and
                  record['consumer_imports']==r46['consumer_imports'],'R46 consumer drift')
            check(record['supervisor_object']==json.loads((HERE/'observe-build.json').read_text())['supervisor_object'],'supervisor differs')
        local=d/l.REL/'j50-local.h'
        check(local.exists()==(variant not in ('e48','off')),'composition scope')
        if local.exists():record['local_header']=digest(local)
        (d/'build.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\n')
        return record
    finally:
        os.chdir(orig)
        j.variant=None

def build(tree,work):
    os.umask(0o077)
    work.mkdir(mode=0o700)
    builds={}
    for v in ORDER:
        print('build:',v,file=sys.stderr,flush=True)
        builds[v]=one(tree,work,v)
    check(len({k['image'] for k in builds.values()})==len(ORDER),'duplicate kernel')
    check(builds['consumer']['supervisor_object']==builds['ok']['supervisor_object'],'R46 recognition')
    pin(tree)
    (work/'builds.json').write_text(json.dumps(builds,indent=2)+'\n')
    return builds

if __name__=="__main__":
    build(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
