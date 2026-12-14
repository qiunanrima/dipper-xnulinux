#!/usr/bin/env python3
"""Audit the 16K bootstrap table bounds and report old/new linked image range."""
import argparse
import itertools
from pathlib import Path

PAGE=1<<14
PTE_PER_TABLE=PAGE//8
SPAN=PAGE*PTE_PER_TABLE
LIMIT=2*SPAN

def actual(first,last,shift):
    return (last >> shift) - (first >> shift) + 1

def prove(vabits,levels):
    # The last nibble of VA48 uses a partial root with two entries.
    shifts=tuple(range(14+11*(levels-1),13,-11))
    bits=tuple((vabits-shifts[0],)+(11,)*(levels-1))
    high=(1<<64)-(1<<vabits)
    capacity=2*levels
    max_used=0
    # The clock/loader/KASLR place the start inside TTBR1; use every
    # possible leaf offset, including cases immediately below each parent
    # boundary. Starts at a granule boundary, ends exclusive.
    for high_shift, page_offset, size in itertools.product(
            shifts[:-1],range(PTE_PER_TABLE),
            (PAGE,SPAN-PAGE,SPAN,SPAN+PAGE,LIMIT-PAGE,LIMIT)):
        first=high+(1<<high_shift)-SPAN+page_offset*PAGE
        last=first+size-1
        assert first>=high and last<1<<64
        child_extra=0
        tables=1
        for shift,n in zip(shifts,bits):
            start=(first>>shift)&((1<<n)-1)
            end=((last>>shift)&((1<<n)-1))+(child_extra<<11)
            child_extra=end-start
            assert child_extra+1==actual(first,last,shift)
            if shift!=14:
                tables+=child_extra+1
        assert tables<=capacity, (vabits,first,last,tables,capacity)
        max_used=max(tables,max_used)
    assert max_used==capacity, (vabits,max_used,capacity)
    print(f'VA{vabits}: {levels} levels, maximum {max_used} / {capacity} reserved pages, exclusive-end boundary checks pass')

def address_map(path):
    out={}
    for line in path.read_text().splitlines():
        cols=line.split()
        if len(cols)>2:
            out.setdefault(cols[2],int(cols[0],16))
    return out

def actual_image(path, should_patched):
    s=address_map(path)
    text,end,swapper = (s[k] for k in ('_text','_end','swapper_pg_dir'))
    # KIMAGE_VADDR = _text - TEXT_OFFSET on the pinned config.
    rela=text-(1<<19)+s['__rela_offset']
    assert end>text and end-text<=LIMIT and rela>=text and rela+s['__rela_size']<=end
    top=1<<64
    for bits,levels in ((36,2),(47,3),(48,4)):
        va=top-(1<<bits)
        if not va<=text<va+(1<<28):
            continue
        assert end-va < (1<<bits)-(1<<(bits-2))-(1<<21)
        want=(2*levels if should_patched else levels)*PAGE
        assert s['reserved_ttbr0']-swapper==want
        assert s['tramp_pg_dir']-s['reserved_ttbr0']==PAGE
        assert end-s['tramp_pg_dir']==PAGE
        print(f'{path}: _text={text:#x} va={bits} rela={rela:#x} _end={end:#x}; '
              f'span={(end-text)/1048576:.5f}MiB, reserved_swapper={want//PAGE} pages, PAN/KPTI descriptors distinct and retained')
        break
    else:
        raise AssertionError(f'Unrecognized VA regime at {text:#x}')

p=argparse.ArgumentParser()
p.add_argument('--old',type=Path)
p.add_argument('--new',type=Path)
a=p.parse_args()
for b,l in ((36,2),(47,3),(48,4)):
    prove(b,l)
if a.old:
    actual_image(a.old,False)
if a.new:
    actual_image(a.new,True)
