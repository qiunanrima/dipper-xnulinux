#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate sealed public-source observations and fixture results, never boot evidence."""
import copy
import hashlib
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from routes34 import (REV,TAR,C33D,SOURCES,SYMBOLS,NOTLINKED,ORDER,EDGES,SHOW,SYSFS,
                      LAYERS,GEOMETRY,SYSCALLS,check,sha)
from interpret34 import cases

RUN={'observations':124, 'combinations':24, 'injected':51, 'changed':3, 'bad_tokens':30,
     'bad_files':18, 'recovery':1, 'opened':402, 'reads':771, 'closed':402}
EXPECTED={'source':'5d20e32db622715fa767d5d663c15b748ffa2d7215d526c3a4962f77ab30e20f','assembly':'ed4adee817d2f9247962a69e894f8907ec93a9179a9699eb93a876616a7f92b6','dt':'62f4de3baaaa439053189a6692344b24d2ae743f8c3fa9d2a1720c1170bd6fdb'}
FILESET=['c34k.c','c34k.h','reader34.c','interpret34.py','test34.c','test34.sh','cross34.py']


def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode('utf-8')).hexdigest()


def audit(doc):
    check(doc['claims']==LAYERS,'run claims changed')
    check([doc['lineage'],doc['tar'],doc['c33d']]==[REV,TAR,C33D],'wrong inputs')
    src=doc['source']
    check(set(src)==set(SOURCES) and all(len(src[k]['lines'])==len(v) for k,v in SOURCES.items()),
          'source anchors')
    build=doc['assembly']
    check(build['checked_build']=='return-off' and build['linked']==sorted(SYMBOLS) and
          build['absent']==sorted(NOTLINKED) and build['init_order']==ORDER,'link scope')
    obs=build['objects']
    check(set(obs)==set(EDGES),'object set')
    for name,expected in EDGES.items():
        record=obs[name]
        section='.rela.init.text' if name=='drivers/of/platform' else '.rela.text'
        check(record['section']==section and record['selected_edges']==expected,'object reference')
    check(obs[SYSFS]['bindings']=={k:{'direct_calls':v,'has_store':k=='status'} for k,v in SHOW.items()},
          'getter table')
    check(len(doc['dt'])==12 and all(x['geometry']==GEOMETRY and not x['static_log_overrides_seen']
          for x in doc['dt'].values()),'ramoops settings')
    for key,h in EXPECTED.items():
        check(fingerprint(doc[key])==h,'sealed board metadata mismatch: '+key)
    test=doc['tests']
    check(test['wrapped']=={key:RUN for key in ['native','sanitized','arm64']},'fixture totals')
    check(test['direct']=={'native':37,'arm64_user':37,'marker':cases()},'direct tests')
    check(test['arm64_observer_imports']==SYSCALLS and test['arm64_observer_sha256']=='386d6be8df1ef226a0d0540f001453cf9fbebaf13818480d6f6aacb08863e21a',
          'unexpected reader dependencies')
    return True


def negative(doc):
    changed=[
        ('claims.kernel_entered','yes'),('claims.actual_pixels','yes'),
        ('claims.android_survived','yes'),('claims.ramoops_persistence','yes'),
        ('claims.drm_cached_state','real'),
        ('assembly.checked_build','on'),('assembly.init_order',[]),
        ('assembly.absent',[]), ('assembly.objects.'+SYSFS+'.bindings',{}),
        ('assembly.objects.drivers/of/platform.section','.rela.text'),
        ('dt',{}), ('source',{}), ('lineage','0'*40),
        ('tests.wrapped.arm64.closed',401),
        ('tests.direct.marker.rejected',0),('tests.arm64_observer_imports',[])]
    for field,new in changed:
        fake=copy.deepcopy(doc)
        where=fake
        keys=field.split('.')
        for key in keys[:-1]:
            where=where[key]
        where[keys[-1]]=new
        try:
            audit(fake)
        except ValueError:
            continue
        raise ValueError('audit accepted altered '+field)
    return len(changed)


if __name__=='__main__':
    check(__debug__,'requires normal Python checks')
    base=Path(__file__).resolve().parent
    check(fingerprint({n:sha(base/n) for n in FILESET})=='ae3bf801c68c6f2cd385fc9462672bdf580d5b99a790fb803c371bc9b9271dc5','observer sources changed')
    data=json.loads((base/'evidence34.json').read_text())
    audit(data)
    print('PASS sealed static and fixture evidence;',negative(data),
          'altered records rejected. No device, pixels, persistent logs or return claimed.')
