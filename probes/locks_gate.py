#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Three public XNU 8796 ARM64 lock units; two-object inspection link, never run."""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys
import time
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

HELPERS = (b'___copy_helper_block_8_32r', b'___destroy_helper_block_8_32r')
PAIR = ('locks', 'lock_group')
STUB = b'@rpath/LockInputs.dylib'
SYSTEM = b'/usr/lib/libSystem.B.dylib'
BINDER = b'dyld_stub_binder'
LIMIT = 8*1024*1024

def macho(g, obj, kind, *, control=False):
    """Bounded, unstripped ARM64 iOS MH_OBJECT (1) or inspection-only MH_DYLIB (6)."""
    g.check(not obj.is_symlink() and obj.is_file() and 32 <= obj.stat().st_size <= LIMIT)
    raw = obj.read_bytes()
    magic, cpu, sub, filetype, count, size, flags = struct.unpack_from('<7I', raw)
    g.check((magic,cpu,sub,filetype) == (0xfeedfacf,0x100000c,0,kind))
    g.check(0 < count <= 128 and 32+size <= len(raw) <= LIMIT)
    at, sections, loaded, versions, symtab, rels = 32, [], [], [], None, 0
    for _ in range(count):
        cmd, length = struct.unpack_from('<II', raw, at)
        g.check(length >= 8 and length%8 == 0 and at+length <= 32+size)
        if cmd == 0x19:
            n, = struct.unpack_from('<I', raw, at+64)
            g.check(72+80*n == length and len(sections)+n <= 255)
            for j in range(n):
                fields = struct.unpack_from('<16s16sQQ5I', raw, at+72+80*j)
                sec, seg, addr, span, loc, _, rel, nrel, attrs = fields
                rels += nrel
                g.check(rels <= len(raw)//8 and (not nrel or (rel >= 32+size and rel+8*nrel <= len(raw))))
                if sec.rstrip(b'\0') in (b'__text',b'__const') and span:
                    g.check(32+size <= loc and loc+span <= len(raw) and addr+span < 1<<64)
                sections.append((seg.rstrip(b'\0'), sec.rstrip(b'\0'), addr, span, loc, rel, nrel, attrs))
        elif cmd == 2:
            g.check(length == 24 and symtab is None)
            symtab = struct.unpack_from('<4I', raw, at+8)
        elif cmd == 0x32:
            g.check(length >= 24)
            versions.append(struct.unpack_from('<II', raw, at+8))
        elif cmd == 0xc:
            off, = struct.unpack_from('<I', raw, at+8)
            g.check(24 <= off < length)
            loaded.append(raw[at+off:raw.index(b'\0', at+off, at+length)])
        # No weak/reexport/upward/lazy dependencies or object-supplied linker options.
        g.check(cmd not in (0x80000018, 0x8000001f, 0x80000023, 0x20, 0x2d))
        at += length
    g.check(at == 32+size and versions == [(2,0x100500)] and symtab is not None)
    if kind == 6:
        if control:
            g.check(flags & 0x80 and loaded == [SYSTEM])
        else:
            g.check(flags & 0x80 and len(loaded) == 2 and set(loaded) == {STUB,SYSTEM})
    else:
        g.check(not loaded)
    pos, n, st, sz = symtab
    g.check(at <= pos and pos+16*n <= st and st+sz <= len(raw) and 0 < n <= 65536)
    g.check(all((not nrel or rel+8*nrel <= pos) and
                (sec not in (b'__text',b'__const') or loc+span <= pos)
                for _,sec,_,span,loc,rel,nrel,_ in sections))
    rows, external = {}, set()
    for i in range(n):
        idx, t, sect, desc, value = struct.unpack_from('<IBBHQ', raw, pos+i*16)
        g.check(0 < idx < sz)
        end = raw.index(b'\0', st+idx, min(st+idx+1024, st+sz))
        name = raw[st+idx:end]
        g.check(name and not t & 0xe0)
        if name.startswith((b'___copy_helper_block_',b'___destroy_helper_block_')):
            g.check(name in HELPERS)
        if t & 1:
            g.check(name not in external)
            external.add(name)
        rows.setdefault(name, []).append((i,t,sect,desc,value))
    return raw, sections, rows, loaded

def unique_text(g, sections, row, length):
    _, _, sect, _, value = row
    g.check(0 < sect <= len(sections) and value%4 == 0)
    seg, sec, addr, size, off, _, _, flags = sections[sect-1]
    g.check(sum(s[:2] == (seg, sec) for s in sections) == 1)
    g.check((seg, sec, flags) == (b'__TEXT', b'__text', 0x80000400))
    g.check(32 <= off and off+size <= length and addr <= value and value+4 <= addr+size)

def observe_block_helpers(g, obj, unit):
    """S59 input signature, including private-external weak def, not weak reference."""
    raw, sections, rows, _ = macho(g, obj, 1)
    expected = set(HELPERS) if unit in PAIR else set()
    g.check(unit in UNITS)
    indexes, addresses = {}, set()
    for symbol in HELPERS:
        matches = rows.get(symbol, ())
        g.check(len(matches) == int(symbol in expected))
        if not matches:
            g.emit(unit+'/'+symbol.decode('ascii'), 'count=0 absent')
            continue
        row, = matches
        idx, t, sect, desc, value = row
        g.check((t,sect,desc) == (0x1f,1,0x00c0))
        unique_text(g, sections, row, len(raw))
        indexes[idx] = symbol
        addresses.add(value)
        g.emit(unit+'/'+symbol.decode('ascii'),
               'count=1 n_type=0x%02x n_desc=0x%04x n_sect=%d __TEXT,__text in_range=1' % (t,desc,sect))
    g.check(len(addresses) == len(expected))
    if not expected:
        return
    # Real uses: adjacent 64-bit copy/dispose pointers in a Blocks descriptor.
    uses = {s:set() for s in HELPERS}
    for j, (seg, sec, _, size, off, rel, n, _) in enumerate(sections):
        for k in range(n):
            slot, bits = struct.unpack_from('<II', raw, rel+8*k)
            idx = bits & 0xffffff
            if not (bits & (1<<27)) or idx not in indexes:
                continue
            g.check(bits>>24 == 0x0e and slot%8 == 0 and slot+8 <= size)
            g.check(seg in (b'__DATA',b'__DATA_CONST') and sec == b'__const' and 32 <= off and off+size <= len(raw))
            g.check(raw[off+slot:off+slot+8] == bytes(8))
            use = (j,slot)
            g.check(use not in uses[indexes[idx]])
            uses[indexes[idx]].add(use)
    copies, destroys = (uses[s] for s in HELPERS)
    g.check(copies and {(j,k+8) for j,k in copies} == destroys)
    g.emit(unit+' helper descriptor pairs', str(len(copies)))

def pair_contract(g, group):
    g.check(tuple(group) == (*PAIR, 'lock_mtx'))
    (a, x), (b, y), (c, z) = group.values()
    g.check(a & b == set(HELPERS) and not ((a | b) & c) and not (set(HELPERS) & (x | y | z)))
    g.check({b'__Block_object_assign', b'__Block_object_dispose'} <= (x & y))
    defs, imports = a | b, (x | y) - (a | b)
    g.check(0 < len(imports) <= 116 and all(re.fullmatch(rb'_[A-Za-z0-9_.$]{1,255}', s) for s in imports))
    return defs, imports

def read_pair(g, path, expected):
    """Reconstruct the pair boundary from actual linked nlists, not just input sets."""
    defs, imports = expected
    raw, sections, rows, loaded = macho(g, path, 6)
    defined, needed, addresses = set(), set(), set()
    for name, matches in rows.items():
        for row in matches:
            _, t, sect, desc, value = row
            if (t & 0x0e) == 0:
                g.check(t == 1 and sect == value == 0 and 1 <= desc>>8 <= len(loaded))
                g.check(name in imports or (name == BINDER and loaded[(desc>>8)-1] == SYSTEM))
                needed.add(name)
            elif name in defs:
                g.check(len(matches) == 1 and t & 0x0e == 0x0e and 0 < sect <= len(sections))
                defined.add(name)
                if name in HELPERS:
                    # Final links localize private externs; n_desc can lose N_WEAK_DEF.
                    g.check(t in (0x0e,0x1e) and desc in (0,0x80))
                    unique_text(g, sections, row, len(raw))
                    addresses.add(value)
            else:
                g.check(not (t & 1))
    g.emit('linked nlists', 'distinct_helpers=%d missing_defs=%d missing_imports=%d' %
           (len(addresses),len(defs-defined),len(imports-needed)))
    g.check(len(addresses) == 2 and defined == defs and needed - {BINDER} == imports)
    return defined, needed - {BINDER}

def apple_linker(g, cc):
    dev = Path('/Applications/Xcode_16.4.app/Contents/Developer').resolve(strict=True)
    def xcrun(*args):
        return g.run(['/usr/bin/xcrun','--sdk','iphoneos',*args]).decode().strip()
    ld = Path(xcrun('--find','ld')).resolve(strict=True)
    sdk = Path(xcrun('--show-sdk-path')).resolve(strict=True)
    g.check(ld.parent == cc.parent and dev in ld.parents)
    g.check(sdk.parent == (dev/'Platforms/iPhoneOS.platform/Developer/SDKs').resolve(strict=True))
    g.check(xcrun('--show-sdk-version') in ('18.5','18.5.0'))
    g.run(['/usr/bin/codesign','--verify','--strict','-R=anchor apple',ld])
    g.emit('Apple ld', 'signature PASS, iPhoneOS SDK 18.5')
    return ld, sdk

ABSENT = b'_xnu_ci_absent_63764d32'

def diagnostic_classes(g, label, diag):
    # Fixed vocabulary and counts only; never print raw text, paths or symbol names.
    kinds = {
        'warning': rb'warning:', 'error': rb'(?:fatal )?error:',
        'obsolete': rb'deprecated|obsolete|ignored|no longer|not supported|unsupported',
        'options': rb'-(?:undefined|fatal_warnings|platform_version|arch|syslibroot|lsystem)\b',
        'duplicate': rb'duplicate symbol', 'unresolved': rb'undefined symbol|symbol\(s\) not found',
        'reference': rb'referenced (?:from|by)|defined in', 'absent-control': ABSENT,
        'search': rb'not found|not a dylib|framework|search path|library|libsystem|sdk|\.tbd',
        'platform': rb'architecture|arm64|ios|macos|platform|version|min-os|deployment',
        'fixup': rb'fixup|reloc|chained|rebase|bind opcode|addend|dyld|stub|auth pointer',
        'codegen': rb'adrp|page21|pageoff12|branch26|out of range|non-pic|position independent|direct access',
        'layout': rb'align|section|segment|offset|too large|not within|overflow|bounds',
        'pic': rb'-fpic|non[- ]pic|non[- ]pie|position independent|not pic',
        'got': rb'\bgot\b|got_load|gotload|__got', 'page': rb'adrp|pageoff12|page21|page offset',
        'membership': rb'\b(?:visibility|hidden|private extern|weak|symbol table|atom|dylib|external)\b',
        'metadata': rb'__kalloc_type|__data_const|__text|__const|__cstring|__got|__unwind|__compact_unwind',
        'blocks': rb'block_object|helper_block|nsconcretestackblock|block_descriptor',
        'locks': rb'\blocks\.o\b', 'group': rb'\block_group\.o\b',
        'fatal-warnings': rb'fatal warnings|warnings? (?:being )?treated as (?:an )?errors?',
        'invalid-input': rb'malformed|invalid|mismatch|corrupt|incompatible|cannot parse|unexpected',
    }
    rows = [b' '.join(t.rsplit(b'/',1)[-1] for t in s.lower().split())
            for s in diag.splitlines() if s.strip()]
    if not rows:
        return
    counts = {}
    for row in rows:
        hits = [key for key, pattern in kinds.items() if re.search(pattern, row)]
        for key in hits or ['unclassified']:
            counts[key] = counts.get(key, 0) + 1
    g.emit(label+' classes', 'lines=%d ' % len(rows) + ' '.join('%s=%d'%p for p in sorted(counts.items())))

def missing_only(g, diag):
    # One known missing reference, with its use site. Reject unrelated errors or warnings.
    lines = [s.strip() for s in diag.splitlines() if s.strip()]
    path = rb'(?:[A-Za-z0-9_./+-]+/)?missing\.o'
    ref = rb'_control_unresolved'
    lld = [rb'ld64\.lld: error: undefined symbol: '+ABSENT,
           rb'>>> referenced by '+path+rb':\(symbol '+ref+rb'\+0x[0-9A-Fa-f]+\)']
    apple = [rb'(?:ld: )?Undefined symbols(?: for architecture arm64)?:',
             rb"(?:\x22"+ABSENT+rb"\x22|'"+ABSENT+rb"'|"+ABSENT+rb"), referenced from:",
             ref+rb' in '+path]
    footer = rb'ld: symbol\(s\) not found(?: for architecture arm64)?'
    g.check(any(len(lines) == len(forms) and all(re.fullmatch(p,s) for p,s in zip(forms,lines))
                for forms in (lld, apple, [*apple,footer])))

def diagnostics(g, label, out, diag):
    # Log counts and fixed categories only. An option mention isn't an undefined symbol.
    fields = ('-undefined', 'undefined symbol', 'symbol(s) not found', 'warning:', 'deprecated',
              'ignored', 'unsupported', 'not found', 'malformed', 'library', 'libsystem',
              'architecture', 'sdk', 'relocation', 'tbd', 'strlen', 'no exported symbols')
    seen, extra = [], 0
    for line in diag.splitlines():
        line = line.strip()
        if not line:
            continue
        hit = re.fullmatch(rb"(?:ld(?:64\.lld)?: (?:error: )?)?duplicate symbol[: \t]+['\x22]?([^'\x22 \t:]+)['\x22]?(?: in:)?", line)
        if hit:
            seen.append(hit[1])
        elif not (re.fullmatch(rb"ld: 2 duplicate symbols(?: for architecture arm64)?", line) or
                  re.fullmatch(rb"(?:>>> defined in )?(?:[A-Za-z0-9_./+-]+/)?strong[12]\.o", line)):
            extra += 1
    if diag.strip() or label.startswith('strong-'):
        g.emit(label+' detail', 'copy=%d destroy=%d other_lines=%d output=%d tags=%s' %
               (seen.count(HELPERS[0]), seen.count(HELPERS[1]), extra, out.exists(),
                ','.join(t for t in fields if t.encode() in diag.lower()) or 'none'))
    return sorted(seen) == sorted(HELPERS) and extra == 0

def check_single(g, out):
    raw, sections, rows, _ = macho(g, out, 6, control=True)
    # The only provider is libSystem. Retain both nonweak helpers and a live SDK import.
    for s in (*HELPERS, b'_control_anchor'):
        row, = rows[s]
        unique_text(g, sections, row, len(raw))
        g.check(row[1] in ((0x0e,0x1e) if s in HELPERS else (0x0f,)) and not row[3] & 0x80)
    imports = set()
    for name, matches in rows.items():
        for _, t, sect, desc, value in matches:
            if (t & 0x0e) == 0:
                g.check(t == 1 and sect == value == 0 and desc>>8 == 1)
                imports.add(name)
    g.check(imports - {BINDER} == {b'_strlen'})

def link_pair(g, work, cc, ld, sdk, group):
    expected = pair_contract(g, group)
    # A non-runnable text interface for exactly these imports, no implementations.
    # libSystem is required for ordinary Apple dylibs. Check every output import.
    symbols = b', '.join(b"'"+s+b"'" for s in sorted(expected[1]))
    tbd = work/'LockInputs.tbd'
    tbd.write_bytes(b"--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-ios ]\ninstall-name: '"+
                    STUB+b"'\nexports:\n  - targets: [ arm64-ios ]\n    symbols: [ "+symbols+b" ]\n...\n")
    g.emit('pair import contract', 'n=%d sha256=%s' % (len(expected[1]),g.sha(tbd.read_bytes())))
    command = [ld,'-arch','arm64','-platform_version','ios','16.5','18.5','-dylib',
               '-fatal_warnings','-syslibroot',sdk]  # Default error policy tested below.
    def link(inputs, label, mode):
        # Never feed the unrelated kernel import contract to the control links.
        libraries = [tbd] if mode == 'pair' else [anchor]
        out = work/(label+'.dylib')
        left = g.DEADLINE-time.monotonic()
        g.check(not out.exists() and left > 0)
        result = subprocess.run([*command,*inputs,*libraries,'-lSystem','-o',out], cwd=work, input=b'',
                                capture_output=True, timeout=min(20,left), check=False)
        diag = result.stdout+result.stderr
        tags = ('duplicate symbol','undefined','warning','unsupported','not found','malformed',
                'unknown','missing','arm64','relocation','incompatible','not allowed','tbd','architecture')
        g.emit(label, 'rc=%d diag=%s' % (result.returncode, ','.join(k for k in tags if k.encode() in diag.lower()) or
                                        ('other' if diag.strip() else 'none')))
        diagnostic_classes(g, label, diag)
        clean_duplicates = diagnostics(g, label, out, diag)
        if mode == 'missing':
            g.check(result.returncode == 1 and not out.exists())
            missing_only(g, diag)
            g.emit(label, 'PASS rejected only the absent external, no output')
            return
        if mode == 'strong':
            g.check(clean_duplicates and result.returncode == 1 and not out.exists())
            g.check(all(re.search(rb"duplicate symbol[: \t'\x22]+"+s+rb"\b", diag) for s in HELPERS))
            g.check(not re.search(rb'undefined|warning|unsupported|not found', diag, re.I))
            g.emit(label, 'PASS both strong duplicates rejected')
            return
        g.check(result.returncode == 0 and not diag.strip())
        if mode == 'single':
            check_single(g, out)
            g.emit(label, 'PASS two independent helper definitions and libSystem strlen')
            return
        actual = read_pair(g, out, expected)
        g.emit(label, 'PASS one of each helper, definitions=%d imports=%d' % tuple(map(len,actual)))
        return actual
    # Ensure the same real system dependency is exercised in the clean and collision controls.
    anchor = work/'anchor.o'
    g.run([cc,*g.TARGET,'-fno-builtin','-x','c','-c','-','-o',anchor], work,
          b'extern unsigned long strlen(const char *);\n'
          b'unsigned long control_anchor(const char *p) { return strlen(p); }\n')
    g.check(g.object_sets(anchor) == ({b'_control_anchor'},{b'_strlen'}))
    # Distinct strong inputs with the exact names; failure must identify both.
    controls = []
    for i in (1,2):
        path = work/('strong%d.o'%i)
        src = b''.join(b'__attribute__((visibility("hidden"))) int '+s[1:]+
                       b'(void) { return %d; }\n' % i for s in HELPERS)
        g.run([cc,*g.TARGET,'-x','c','-c','-','-o',path], work, src)
        raw, sections, rows, _ = macho(g, path, 1)
        g.check({name for name in rows if any(row[1]&1 for row in rows[name])} == set(HELPERS))
        for s in HELPERS:
            row, = rows[s]
            g.check(row[1:4] == (0x1f,1,0))
            unique_text(g, sections, row, len(raw))
        controls.append(path)
    originals = [work/(unit+'.o') for unit in PAIR]
    # Add exactly one unresolved reference to the first independent positive control.
    missing = work/'missing.o'
    g.run([cc,*g.TARGET,'-x','c','-c','-','-o',missing], work,
          b'extern int xnu_ci_absent_63764d32(void);\n'
          b'int control_unresolved(void) { return xnu_ci_absent_63764d32(); }\n')
    g.check(g.object_sets(missing) == ({b'_control_unresolved'},{ABSENT}))
    g.check(ABSENT not in expected[0] | expected[1] | set(HELPERS))
    # Collect independent observations, but require every single verdict before passing.
    cases = [('single', str(i), [p]) for i,p in enumerate(controls,1)]
    cases.append(('missing','external',[controls[0],missing]))
    for order, label in ((1,'forward'),(-1,'reverse')):
        cases.extend((('strong',label,controls[::order]), ('pair',label,originals[::order])))
    failed, results = [], []
    for mode, suffix, inputs in cases:
        label = mode+'-'+suffix
        try:
            result = link(inputs,label,mode)
            if mode == 'pair':
                results.append(result)
        except (g.Failure,KeyError,ValueError,struct.error) as exc:
            failed.append(label)
            g.emit(label, 'FAIL ('+type(exc).__name__+')')
    g.check(not failed and len(results) == 2 and results[0] == results[1] == expected)
    return results[0]

def boundary(g, actual, group):
    # Preserve the pinned no-overlap gate on the measured pair plus the third TU.
    unresolved = g.boundary([actual, group['lock_mtx']])
    definitions, references = zip(*group.values())
    g.check(unresolved == set.union(*references) - set.union(*definitions))
    return unresolved

def inspect(g, work, obj, name):
    _, sites, exports = UNITS[name]
    g.check(not obj.is_symlink() and obj.is_file() and 32 <= obj.stat().st_size <= LIMIT)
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
    g.check(len(u) == dict(locks=84,lock_group=32,lock_mtx=54)[name])
    observe_block_helpers(g, obj, name)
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
            group = {}
            for name in UNITS:
                stage = name+' source'
                unit = original(g, src, work, cc, flags, amended, name)
                stage = name+' compile'
                obj = work/(name+'.o')
                g.run([cc, *amended, '-Werror=unknown-attributes','-Werror=ignored-attributes','-c',unit,'-o',obj], work)
                stage = name+' object'
                group[name] = inspect(g, work, obj, name)
            stage = 'global definition overlap'
            pair_contract(g, group)
            stage = 'Apple linker and iPhoneOS SDK'
            ld, sdk = apple_linker(g, cc)
            stage = 'two-unit link and strong controls'
            actual = link_pair(g, work, cc, ld, sdk, group)
            stage = 'measured symbol boundary'
            unresolved = boundary(g, actual, group)
            stage = 'expected external references'
            g.check(unresolved)
            g.emit('symbol boundary', 'two private weak helpers coalesced; external=%d' % len(unresolved))
            stage = 'final source tree fingerprint'
            g.verify_tree(src)
            g.emit('locks', '3/3 objects, 4/4 lock exports, 5/5 typed records; two-object probe only, no kernel link or runtime')
        return 0
    except Exception as exc:
        print(stage+': FAIL ('+type(exc).__name__+')', flush=True)
        return 1

if __name__ == '__main__':
    sys.dont_write_bytecode = True
    sys.exit(main())
