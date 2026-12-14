#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Dispatch only the pinned private Linux virt images; no raw terminal data saved."""
from pathlib import Path
import re,sys,json
import builde, link45, suite45 as s, checke
from checke import check,HERE
def evaluate(buf,board,name,cold):
    mode=name
    row=s.validate(buf,mode,cold,*board)
    prefix=b'E48 STATS '
    lines=[l for l in buf.splitlines() if l.startswith(prefix)]
    check(len(lines)==buf.count(b'E48 ')==1,'missing/duplicate result')
    check(buf.index(s.GATE)<buf.index(prefix)<buf.index(b'R45 PRE '),'order')
    check(cold or buf.index(b'FKI49 direct-subset')<buf.index(prefix),'premature result')
    fields={}
    for item in lines[0][len(prefix):].split():
        check(re.fullmatch(rb'[a-z_]+=-?[0-9]+',item),'counter')
        k,v=item.decode().split('=')
        check(k not in fields,'duplicate counter')
        fields[k]=int(v)
    checke.rules(fields,name,board[1],cold)
    row.update(case=name,private=fields,tcg='multi' if board[1]==2 else 'single')
    return row
def mutations(buf,board,name,cold):
    mode=name
    count=s.reject_mutations(buf,mode,cold,*board)
    prefix=b'E48 STATS '
    line=next(l for l in buf.splitlines() if l.startswith(prefix))
    bad=[b'',line+b'\r\n'+line,line+b' empty=1',line+b' alien=1']
    for item in line[len(prefix):].split():
        key,num=item.split(b'=')
        bad.append(line.replace(b' '+item,b' '+key+b'='+str(int(num)+1).encode()))
    for corrupt in bad:
        try: evaluate(buf.replace(line,corrupt,1),board,name,cold)
        except RuntimeError: continue
        raise RuntimeError('corruption accepted')
    return count+len(bad)
def run(tree,work):
    builde.pin(tree)
    if not work.exists():
        builde.build(tree,work)
    builds=json.loads((work/'builds.json').read_text())
    check(builds==json.loads((HERE/'builds.json').read_text()),'unexpected relink')
    check(tuple(builds)==checke.CASES and tuple(s.BOARDS)==checke.BOARDS,'matrix')
    rd=tree/'raminit/ram.cpio'
    link45.match(rd,s.RD)
    rows=[]
    for board in reversed(s.BOARDS):
        for name,cold in [(m,False) for m in checke.CASES]+[('observe',True)]:
            directory=work/name
            info=builds[name]
            image=directory/'test.virt'
            link45.match(image,info['image'])
            link45.match(directory/'vmlinux',info['elf'])
            link45.match(directory/'supervisor.o',info['supervisor_object'])
            print('VM',board[0],name,'cold' if cold else 'normal',file=sys.stderr,flush=True)
            buf=s.boot(image,rd,*board,cold)
            try:
                row=evaluate(buf,board,name,cold)
                row['mutations']=mutations(buf,board,name,cold)
            except Exception:
                for l in buf.splitlines():
                    if l.startswith((b'R45 ',b'E48 ',b'initcall run_fki49',b'FKI49 direct-subset')):
                        print(l[:332].decode(errors='replace'),file=sys.stderr)
                raise
            rows.append(row)
            link45.match(image,info['image'])
            (work/'partial.json').write_text(json.dumps(rows,indent=2)+'\n')
    builde.pin(tree)
    result=dict(scope='Linux owner wait queue and private peer; host-reserved channel 0 only. No board or XNU.',
        mutations=sum(r['mutations'] for r in rows),results=rows)
    out=work/'verified.json'
    out.write_text(json.dumps(result,indent=2)+'\n')
    print(checke.review(out),file=sys.stderr)
    print(out.read_text(),end='')
if __name__=='__main__':
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
