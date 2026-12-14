#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run only approved, exact-image Linux CPU checks. No raw console is saved."""
from pathlib import Path
import os, sys, re, json
from build50 import HERE,BASE,need
from check50 import BOARDS, PLAN, BUILD_SHA, builds, review, rules
expected=builds()
sys.path.insert(0,str(BASE))
import suite45 as s, builde, link45

def parse(buf,prefix):
    lines=[l for l in buf.splitlines() if l.startswith(prefix)]
    need(len(lines)==1 and buf.count(prefix[:4])==1,'duplicate or missing marker')
    fields={}
    for item in lines[0][len(prefix):].split():
        need(re.fullmatch(rb'[a-z_]+=-?[0-9]+',item),'field syntax')
        k,v=item.decode().split('=')
        need(k not in fields,'field duplicate')
        fields[k]=int(v)
    return fields

def evaluate(buf,board,name,cold):
    row=s.validate(buf,name,cold,*board)
    base=parse(buf,b'E48 STATS '); new=parse(buf,b'E50 STATS ')
    need(buf.index(s.GATE)<buf.index(b'E50 STATS ')<buf.index(b'E48 STATS ')<buf.index(b'R45 PRE '),'witness order')
    need(cold or buf.index(b'FKI49 direct-subset')<buf.index(b'E50 STATS '),'premature stats')
    rules(base,new,board[1],name,cold)
    row.update(base=base,new=new,tcg='multi' if board[1]==2 else 'single')
    return row

def replays(buf,board,name,cold):
    n=s.reject_mutations(buf,name,cold,*board)
    for tag in (b'E48 STATS ',b'E50 STATS '):
        line=next(l for l in buf.splitlines() if l.startswith(tag))
        bad=[b'',line+b'\r\n'+line,line+b' unknown=0',line+b' '+line[len(tag):].split()[0]]
        for item in line[len(tag):].split():
            key,v=item.split(b'=')
            bad.append(line.replace(b' '+item,b' '+key+b'='+str(int(v)+1).encode()))
        for corrupt in bad:
            try:
                evaluate(buf.replace(line,corrupt,1),board,name,cold)
            except RuntimeError:
                n+=1
                continue
            raise RuntimeError('accepted bad stats')
    return n

def run(tree,w):
    os.umask(0o077)
    builde.pin(tree)
    d=w/'images'
    need(json.loads((d/'builds.json').read_text())==expected,'build mismatch')
    rd=tree/'raminit/ram.cpio'
    rows=[]
    for i,(n,name,cold) in enumerate(PLAN,1):
        o=d/name; board=BOARDS[n]; exp=expected[name]
        image=o/'test.virt'
        link45.match(rd,s.RD)
        link45.match(image,exp['image'])
        link45.match(o/'vmlinux',exp['elf'])
        link45.match(o/'supervisor.o',exp['supervisor_object'])
        print(i,board,name,'cold' if cold else 'warm',file=sys.stderr,flush=True)
        buf=s.boot(image,rd,*board,cold)
        try:
            row=evaluate(buf,board,name,cold)
            row.update(ordinal=i,image=exp['image'],mutations=replays(buf,board,name,cold))
        except Exception:
            for line in buf.splitlines():
                if line.startswith((b'E48 ',b'E50 ',b'R45 ',b'initcall run_fki49')):
                    print(line[:480].decode(errors='replace'),file=sys.stderr)
            raise
        rows.append(row)
        link45.match(image,exp['image'])
        print('  ms',row['elapsed_ms_floor'],'new',row['new']['checks'],'malformed',row['mutations'],file=sys.stderr,flush=True)
    builde.pin(tree)
    out=w/'results50.json'
    with out.open('x') as f:
        json.dump(dict(type='Linux-only E50',manifest=BUILD_SHA,results=rows,
                       mutations=sum(r['mutations'] for r in rows)),f,indent=2)
        f.write('\n')
    print(review(out))

if __name__=='__main__':
    run(*(Path(a).resolve() for a in sys.argv[1:]))
