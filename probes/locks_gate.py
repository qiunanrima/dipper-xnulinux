#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compile-only check of three public XNU 8796 ARM64 lock translation units."""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import re
import shlex
import struct
import sys
import tempfile

HELPER = '1b42afc57e8163582e1c0fcb9418f2a0f27a9ae999e918a5e6050c0519684573'
BUILTINS = ('__builtin_xnu_type_summary', '__builtin_xnu_type_signature')
UNITS = {
    'locks': ('764788114792238d8c221b483f8c4bf998fac9c2bf4200df7463cc9e7145a88e',
              ('gate_t',), ('lck_mtx_startup_init',)),
    'lock_group': ('8a1685a36a394e39358abb760dc67a722ba37e9fcf43bf1d6b7a0f9504f185e8',
                   ('lck_grp_attr_t', 'lck_grp_t', 'lck_attr_t'), ('lck_grp_startup_init',)),
    'lock_mtx': ('5f9ff0a16afff688a71e0bddf8ca5e1c0311ae9862c50dd36ed1f5f80e75264b',
                 ('lck_mtx_t',), ('lck_mtx_lock', 'lck_mtx_unlock')),
}
LAYOUT = b"""
#include <kern/kalloc.h>
_Static_assert(sizeof(struct kalloc_type_view) == 64, "record");
_Static_assert(__builtin_offsetof(struct kalloc_type_view, kt_zv.zv_name) == 16, "site");
_Static_assert(__builtin_offsetof(struct kalloc_type_view, kt_signature) == 32, "signature");
"""

def verified(path):
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != HELPER:
        raise ValueError('helper')
    spec = importlib.util.spec_from_file_location('verified_provider', path)
    g = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g)
    return g

def prepare(g, src, work, cc, mig, exact):
    gen = work/'generated'
    mk = (gen/'osfmk/Makefile').read_text()
    for name in UNITS:
        g.check(mk.splitlines().count(name+'.o: $(SOURCE_DIR)/osfmk/kern/'+name+'.c') == 1)
    line, = re.findall(r'(?m)^export[ \t]+CONFIG_DEFINES[ \t]*=(.*)$', mk)
    vector = shlex.split(line)
    g.check(g.sha(b''.join(k.encode()+b'\0' for k in vector)) == g.CONFIG['osfmk'])
    g.check(g.sha((gen/'osfmk/meta_features.h').read_bytes()) ==
            '17f8534bc237b2c4016250fdbfc1b83ab30e2402880c6efa052b3b7978bea5c7')
    # Only lock_group.c uses a generated MIG interface. Private helper instance.
    inc = work/'interfaces'
    (inc/'mach').mkdir(parents=True)
    g.MIG_HEADERS = {}
    g.MIG_PROVIDER = {'mach_host_server': g.MIG_PROVIDER['mach_host_server']}
    g.more_mig(src, work, cc, mig, vector, exact)
    raw = (inc/'mach/mach_host_server.h').read_bytes()
    rows = re.findall(rb'\{\s*"([a-zA-Z0-9_]+)"\s*,\s*([0-9]+)\s*\}', raw)
    g.check(len(rows) == len({i for n,i in rows}) == len({n for n,i in rows}) == 25)
    g.check(g.sha(b''.join(n+b' '+i+b'\n' for n,i in sorted(rows))) ==
            'cb2e4fef50e5c90ea2ee348eb15e42d31a2cb8e38c595d85167ac99c8f2d3e42')
    paths = [inc, work/'export', gen/'osfmk', gen/'pexpert', gen/'bsd',
             *(src/d for d in ('osfmk','pexpert','libkern','bsd','iokit','.','EXTERNAL_HEADERS','osfmk/libsa'))]
    flags = [*g.TARGET, *g.FLAGS, *('-I'+str(p) for p in paths), *vector,
             '-DMACH_KERNEL_PRIVATE=1', '-DMACH_KERNEL=1', '-include', gen/'osfmk/meta_features.h']
    amended = g.layout_gate(src, work, cc, flags)
    g.run([cc, *amended, '-x','c','-fsyntax-only','-'], work, LAYOUT)
    return flags, amended

def original(g, src, work, cc, flags, amended, name):
    digest, sites, exports = UNITS[name]
    path = src/'osfmk/kern'/(name+'.c')
    g.check(g.sha(path.read_bytes()) == digest)
    before = g.run([cc, *flags, '-E','-P',path], work).decode()
    after = g.run([cc, *amended, '-E','-P',path], work).decode()
    g.pp_check(before, after)  # Public comparison helper: two reserved identifiers only.
    g.check(after.count('__kalloc_type,') == len(sites))
    g.check(all(re.search(r'(?m)^'+s+r'\([^\n]+\)\s*\{', after) for s in exports))
    g.check(all(fn+'('+s+')' in after for fn in BUILTINS for s in sites))
    dep = g.run([cc, *amended, '-M','-MT','verified',path], work).decode()
    g.check('/comparison/arm/pmap/pmap.h' in dep)
    g.check(('/interfaces/mach/mach_host_server.h' in dep) == (name == 'lock_group'))
    return path

def observe_block_helpers(g, raw, unit):
    """Report two public helper nlists only. Never change the sets passed to boundary."""
    wanted = (b'___copy_helper_block_8_32r', b'___destroy_helper_block_8_32r')
    # Called only after object_sets validated LC_SYMTAB and the segment bounds.
    ncmds, = struct.unpack_from('<I', raw, 16)
    at, sections, records, symtab = 32, [], {k: [] for k in wanted}, None
    bound = max(map(len, wanted))+1
    for _ in range(ncmds):
        cmd, length = struct.unpack_from('<II', raw, at)
        if cmd == 0x19:
            nsects, = struct.unpack_from('<I', raw, at+64)
            for j in range(nsects):
                off = at+72+80*j
                sec, seg, addr, size = struct.unpack_from('<16s16sQQ', raw, off)
                flags, = struct.unpack_from('<I', raw, off+64)
                label = seg.rstrip(b'\0')+b','+sec.rstrip(b'\0')
                label = (label.decode('ascii') if re.fullmatch(rb'__[A-Za-z0-9_]{1,14},__[A-Za-z0-9_]{1,14}', label)
                         else 'other-'+g.sha(label)[:12])
                sections.append((label, flags, addr, size))
        elif cmd == 2:
            symtab = struct.unpack_from('<4I', raw, at+8)
        at += length
    pos, count, st, sz = symtab
    for i in range(count):
        k, t, sect, desc, value = struct.unpack_from('<IBBHQ', raw, pos+i*16)
        if t & 0xe0 or not 0 < k < sz:
            continue
        end = raw.find(b'\0', st+k, min(st+sz, st+k+bound))
        if end < 0 or raw[st+k:end] not in records:
            continue
        valid = (t & 0x0e) == 0x0e and 0 < sect <= len(sections)
        label, flags, addr, size = sections[sect-1] if valid else ('none', 0, 0, 0)
        weak = int(valid and (t & 1) and bool(desc & 0x80))
        records[raw[st+k:end]].append(
            'n_type=0x%02x n_desc=0x%04x n_sect=%d section=%s flags=0x%08x '
            'in_range=%d ext=%d pext=%d external_weak_def=%d' %
            (t, desc, sect, label, flags, addr <= value < addr+size, t & 1, bool(t & 0x10), weak))
    for symbol, rows in records.items():
        g.emit(unit+'/'+symbol.decode('ascii'), 'count=%d %s' %
               (len(rows), rows[0] if len(rows) == 1 else ('absent' if not rows else 'not unique')))

def inspect(g, work, obj, name):
    _, sites, exports = UNITS[name]
    d, u = g.object_sets(obj)
    table = g.run(['/usr/bin/xcrun','nm','-g',obj], work).decode()
    g.check(all(('_'+s).encode() in d and re.search(r'(?m)\bT _'+s+'$', table) for s in exports))
    raw = obj.read_bytes()
    g.check(all(b'site.'+s.encode()+b'\0' in raw for s in sites))
    g.check(g.sections(obj).get(b'__kalloc_type') == len(sites)*64)
    # Demand two real pointer relocations for each typed record, not just strings.
    cmds, total = struct.unpack_from('<II', raw, 16)
    at, seen = 32, 0
    for _ in range(cmds):
        cmd, n = struct.unpack_from('<II', raw, at)
        if cmd == 0x19:
            for j in range(struct.unpack_from('<I', raw, at+64)[0]):
                off = at+72+80*j
                sec, seg, _, size, _, _, rel, count = struct.unpack_from('<16s16sQQIIII', raw, off)
                if sec.rstrip(b'\0') != b'__kalloc_type':
                    continue
                seen += 1
                g.check(seg.rstrip(b'\0') == b'__DATA_CONST' and 32+total <= rel and rel+8*count <= len(raw))
                slots = set()
                for k in range(count):
                    slot, desc = struct.unpack_from('<II', raw, rel+8*k)
                    if desc>>28 == 0 and (desc>>25)&3 == 3 and not desc&(1<<24):
                        g.check(slot+8 <= size)
                        slots.add(slot)
                g.check(all(i+j in slots for i in range(0,size,64) for j in (16,32)))
        at += n
    g.check(seen == 1)
    observe_block_helpers(g, raw, name)
    g.emit(name, 'PASS exports=%d typed_records=%d imports=%d' % (len(exports),len(sites),len(u)))
    return d, u

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--xnu', required=True, type=Path)
    p.add_argument('--xcode', required=True, type=Path)
    a = p.parse_args()
    stage = 'pinned helper'
    try:
        g = verified(Path(__file__).with_name('provider_gate.py'))
        with tempfile.TemporaryDirectory(dir='/tmp', prefix='xnu-locks-') as tmp:
            work = Path(tmp).resolve()
            stage = 'toolchain'
            cc = g.apple(a.xcode.resolve(strict=True))
            mig = g.apple_mig(cc)
            g.check(g.run(['/usr/bin/xcodebuild','-version']).splitlines() == [b'Xcode 16.4', b'Build version 16F6'])
            for fn in BUILTINS:
                stage = fn
                g.capability(fn, g.PROBES[fn], cc, work)
                g.emit(fn, 'PASS')
            stage = 'tree and DEVELOPMENT ARM64 configuration'
            src = a.xnu.resolve(strict=True)
            g.verify_tree(src)
            g.prepare(src, work, cc, g.macos_host_flags())
            stage = 'MIG and layout'
            flags, amended = prepare(g, src, work, cc, mig, False)
            group = []
            for name in UNITS:
                stage = name+' source'
                unit = original(g, src, work, cc, flags, amended, name)
                stage = name+' compile'
                obj = work/(name+'.o')
                g.run([cc, *amended, '-Werror=unknown-attributes','-Werror=ignored-attributes','-c',unit,'-o',obj], work)
                stage = name+' object'
                group.append(inspect(g, work, obj, name))
            stage = 'global definition overlap'
            units = tuple(UNITS)
            for i, (defs, _) in enumerate(group):
                for j, (earlier, _) in enumerate(group[:i]):
                    overlap = sorted(defs & earlier)
                    if overlap:
                        # Public C identifiers only; no native diagnostics, paths or full symbol tables.
                        sample = [s.decode('ascii') if re.fullmatch(rb'_[A-Za-z0-9_]{1,80}', s)
                                  else 'other-'+g.sha(s)[:12] for s in overlap[:3]]
                        g.emit(units[j]+'/'+units[i], 'duplicates=%d first=%s' % (len(overlap), ','.join(sample)))
            unresolved = g.boundary(group)
            stage = 'expected external references'
            g.check(unresolved)
            g.emit('symbol boundary', 'no duplicate definitions; external=%d' % len(unresolved))
            stage = 'final source tree fingerprint'
            g.verify_tree(src)
            g.emit('locks', '3/3 objects, 4/4 lock exports, 5/5 typed records; compile only, no link or runtime')
        return 0
    except Exception as exc:
        print(stage+': FAIL ('+type(exc).__name__+')', flush=True)
        return 1

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    sys.exit(main())
