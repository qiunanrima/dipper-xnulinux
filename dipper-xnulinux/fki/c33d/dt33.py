#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline checks for these specific generated FDT v17 blobs and Linux images only."""
from hashlib import sha256
from pathlib import Path
from struct import unpack, unpack_from
import json, sys, zlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
from prepare33 import check, sha, write

MAGIC = 0xd00dfeed


def readtree(buf):
    magic, size, start, strtab, rsv, ver, compat, boot, lstr, ltree = unpack_from(">10I",buf)
    check(magic==MAGIC and size==len(buf) and 40<=rsv<start and start%4==0 and
          start+ltree<=strtab and strtab+lstr<=size and ver==17 and compat<=17, 'FDT header')
    n = start
    limit = start+ltree
    nodes, stack = {}, []
    while n+4<=limit:
        token = unpack_from('>I',buf,n)[0]
        n += 4
        if token == 1:
            end = buf.index(b'\0',n,limit)
            name = buf[n:end].decode('ascii')
            check(bool(name)==bool(stack) and '/' not in name, 'FDT begin')
            stack.append(name)
            key = tuple(stack)
            check(key not in nodes and len(stack)<80,'duplicate node or excessive depth')
            nodes[key] = {}
            n = (end+4) & ~3
        elif token == 2:
            check(stack, 'FDT end')
            stack.pop()
        elif token == 3:
            check(n+8<=limit and stack, 'FDT property')
            length, offset = unpack_from('>II',buf,n)
            n += 8
            check(offset<lstr and length<=limit-n, 'FDT property size')
            start = strtab+offset
            prop = buf[start:buf.index(b'\0',start,strtab+lstr)].decode('ascii')
            check(prop and prop not in nodes[tuple(stack)], 'FDT duplicate key')
            nodes[tuple(stack)][prop] = buf[n:n+length]
            n = (n+length+3)&~3
        elif token == 9:
            check(not stack and n == limit and ('',) in nodes,'FDT incomplete')
            return nodes
        elif token != 4:
            raise ValueError('FDT token')
    raise ValueError('missing FDT end')


def verify_board(data):
    nodes = readtree(data)
    root = nodes[('',)]
    model = root['model'].rstrip(b'\0').decode()
    check('Dipper' in model and b'qcom,sdm845' in root['compatible'].split(b'\0'),'unexpected SoC')
    chip, rev = unpack('>II',root['qcom,msm-id'])
    board, sub = unpack('>II',root['qcom,board-id'])
    check(chip==321 and rev in [0x20000,0x20001] and 50<=board<=55 and sub==0,'board identity')

    def compat(name):
        return [k for k,x in nodes.items() if name in x.get('compatible',b'').split(b'\0')]

    def enabled(key):
        return all(nodes[key[:i]].get('status',b'okay\0') in (b'okay\0', b'ok\0') for i in range(1,len(key)+1))

    controllers = compat(b'qcom,dwc-usb3-msm')
    cores = compat(b'snps,dwc3')
    check(len(controllers)==len(cores)==2 and {k[:-1] for k in cores} == set(controllers),'USB binding')
    rows = []
    for k in cores:
        x=nodes[k]
        rows.append((unpack('>I', x['usb-core-id'])[0], enabled(k),
                     x.get('dr_mode',b'unspecified\0').rstrip(b'\0').decode(),
                     x['maximum-speed'].rstrip(b'\0').decode()))
    check(sorted(rows)==[(0,True,'unspecified','high-speed'),(1,False,'host','high-speed')],
          'unexpected USB controller '+str(rows))
    for name in (b'qcom,pshold',b'ramoops'):
        found = compat(name)
        check(len(found)==1 and enabled(found[0]),'reset or pstore binding')
    return {'model':model,'board':board,'revision':rev,'usb':[list(i) for i in sorted(rows)],
            'pshold':True,'ramoops':True}


def dtbs(b, o, compare=True):
    p = b/'proof'
    raw = (p/'stock.dtbs').read_bytes()
    entries = {v.split()[1]:v.split()[0] for v in raw.decode('ascii').splitlines()}
    check(len(entries)==24 and len(set(entries.values()))==24, 'DTB list')
    if compare:
        for name in ['on','fresh']:
            check((p/(name+'.dtbs')).read_bytes()==raw, 'changed '+name+' dtbs')
    dt = o/'arch/arm64/boot/dts'
    check(sorted(f.relative_to(dt).as_posix() for f in dt.rglob('*.dtb'))==
          sorted('qcom/'+s for s in entries), 'stale DTBs')
    seen = {}
    for fn,h in entries.items():
        data=(dt/'qcom'/fn).read_bytes()
        check(sha256(data).hexdigest()==h,'DTB digest '+fn)
        if fn.startswith('dipper-'):
            seen[fn]=verify_board(data)
        else:
            check(unpack_from('>II',data)==(MAGIC,len(data)), 'non-Dipper FDT')
    check({(i['board'],i['revision']) for i in seen.values()}==
          {(n,r) for n in range(50,56) for r in (0x20000,0x20001)} and len(seen)==12,
          'not a complete device matrix')
    return {'sha256':entries,'dipper':seen}


def gz(data):
    inflate=zlib.decompressobj(16+zlib.MAX_WBITS)
    result=inflate.decompress(data,160*1024*1024)
    check(inflate.eof and not inflate.unconsumed_tail,'invalid or overlarge gzip')
    return result,inflate.unused_data


def segments(blob, dt):
    ids={h:n for n,h in dt['sha256'].items()}
    order=[]
    while blob:
        magic,size=unpack_from('>II',blob)
        check(magic==MAGIC and 40<=size<=len(blob),'bad FDT header')
        h=sha256(blob[:size]).hexdigest()
        check(h in ids, 'unexpected or duplicate FDT')
        order.append(ids.pop(h))
        blob=blob[size:]
    check(not ids and len(order)==24,'missing FDT')
    return order


def image(o, dt, cfg, on):
    boot = o/'arch/arm64/boot'
    raw=(boot/'Image').read_bytes()
    comp=(boot/'Image.gz').read_bytes()
    bundle=(boot/'Image.gz-dtb').read_bytes()
    check(bundle.startswith(comp) and gz(comp)==(raw,b''),'not the generated kernel')
    order = segments(bundle[len(comp):],dt)
    offset,size,flags=unpack_from('<QQQ',raw,8)
    check(raw[56:60]==b'ARM\x64' and ((flags>>1)&3)==1 and (flags&1)==0 and
          size>=len(raw) and offset%4096==0, 'arm64 image header')
    marker=b'IKCFG_ST\x1f\x8b'
    check(raw.count(marker)==1,'configuration marker')
    content, tail=gz(raw[raw.index(marker)+8:])
    check(content==cfg.read_bytes() and tail[:8]==b'IKCFG_ED','wrong embedded configuration')
    for tag in (b'FKI49 readiness wired=',b'FKI49 direct-subset PASS',b'not an XNU boot marker'):
        check(raw.count(tag)==int(on),'diagnostic string count')
    for tag in (b'C31 PASS',b'C32J PASS',b'C30S PASS',b'VM22 userspace-ready'):
        check(tag not in raw,'VM test data')
    return {'bytes':len(bundle), 'raw_bytes':len(raw), 'gz_bytes':len(comp),
            'arm64_flags':flags,'arm64_size':size,'text_offset':offset,'ikconfig':sha(cfg),
            'raw':sha(boot/'Image'),'gzip':sha(boot/'Image.gz'),'appended':sha(boot/'Image.gz-dtb'),
            'dt_order':order,'diagnostic_markers':3 if on else 0}

if __name__=='__main__':
    b,o=map(Path,sys.argv[1:3])
    dt=dtbs(b,o,'--stock' not in sys.argv)
    print('PASS 24/24 FDT; six board IDs x two SoC revisions; primary high-speed, secondary disabled; pshold and ramoops')
    if '--stock' not in sys.argv:
        write(b/'proof'/'dt33.json',json.dumps(dt,indent=2,sort_keys=True)+'\n')
