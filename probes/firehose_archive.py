#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Audited single-member Firehose archive and separate cc_kext slice check.
The S70 compile, SDK and projection checks run unchanged. No kernel link.
Only allowlisted public symbol names are reported. No SDK contents are copied.
"""
import hashlib, importlib.util, os, re, struct, subprocess, sys, tempfile
from pathlib import Path

# Bootstrap verifies these two files before this module is entered. Check again
# before loading the previous source from this isolated immutable directory.
base = Path(__file__).with_name('firehose_projected.py')
if base.is_symlink() or hashlib.sha256(base.read_bytes()).hexdigest() != (
        '873a832b013e3c69297823ac7000e1f60f1aabdb1c7ec25adc09e9fb1ff756c3'):
    raise SystemExit(1)
spec = importlib.util.spec_from_file_location('checked_compile', base)
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)
need = s.need

# Additional anchors at the same pinned public Apple XNU commit. Source
# references are not linked providers; do not put these in the include path.
REFS = {
    "osfmk/kern/clock.c": "001630fcf2089f7f8df7c39ee79f8ba9279b84aa06ec5d8883b016eb15fdc5b1",
    "osfmk/conf/files": "1e4d676564f5a2cfa6dc2fadd22a034ad9ca4ed267a082e0f4b236f0c2fbe7b6",
    "config/Mach.exports": "96b5c5dc21e684538180edb88a347033b368fb2b99544227e8142f974cbecc42",
    "libkern/os/log.c": "f1aa9bf4d5a990f8bd5bcd56cd58dc4aea7ccd14b0f19e47e4dbcca294e99b82",
    "bsd/kern/subr_log.c": "736800e5ed3a476a576af3aad76acd333c391a91ef14080a0230c2d3b3ccf800",
    "osfmk/arm64/bcopy.s": "e01aa92db4f9f283e250103e7d20a935e9a707a18cb5d6e4a3b518c3440f7c22",
    "osfmk/arm64/bzero.s": "c10f00e5118ae906cd8051ebd879aacdfaad097427c91bebc3bc337ccb3e875d",
    "libkern/stack_protector.c": "dc25705d2ccd77ec4f79eca8e9280b8683f8b4f0c15c526991836725186d40bd",
    "osfmk/kern/debug.c": "7040662ce38dd45a0ea358cabd1182c732c65bf61970b1ca14828ef61244e46f",
    "osfmk/kern/thread.c": "51f0f5d349b69e326f41d885ce9925f08b4b18be03a7c04d628e41833913f3cd",
    "osfmk/arm64/machine_routines.c": "0064d9e4dd2cbde3200564b2f03cadeb30afb97942a1f6a3475862ddefda9d67",
    "osfmk/arm/cpu_common.c": "668ab7f3ccbbb06576a5c23500807a4a782daaf4e8e81280762770287879f0f9",
    "osfmk/device/subrs.c": "9c663fa2488adbafbbe73d419c77694ec882293f4b610e9ba5539e035285f8c3",
    "makedefs/MakeInc.def": "3574d6e9ca26f05fd7f88cb675eaabeb28804a9bc6b7f10b592df5a4f13580a9",
    "makedefs/MakeInc.kernel": "4c2208998504454e18acfd56dae2810e69b1c912606df6a35c11e4c2e7f17937"
}
LOG, BSD = 'libkern/os/log.c', 'bsd/kern/subr_log.c'
# Suffix: dispatch declaration, dispatch definition, XNU caller, call line.
API = {
    'buffer_tracepoint_reserve': (71, 1403, LOG, 626),
    'buffer_tracepoint_flush': (75, 1428, LOG, 632),
    'buffer_create': (79, 1415, BSD, 547),
    'merge_updates': (82, 1435, BSD, 505),
    'kernel_configuration_valid': (85, 1457, BSD, 534),
}
# Suffix: dispatch declaration, source of the corresponding XNU definition.
CALLBACKS = {
    'buffer_push_to_logd': (56, LOG, 735), 'critical_region_enter': (57, LOG, 760),
    'critical_region_leave': (58, LOG, 767), 'allocate': (59, LOG, 742),
    'buffer_kernel_chunk_count': (60, BSD, 108), 'num_kernel_io_pages': (61, BSD, 110),
}
OTHER = {
    '_firehose_buffer_create': (236, 323),
    '_firehose_buffer_tracepoint_reserve_slow': (240, 1337),
    '_firehose_buffer_ring_enqueue': (253, 1088),
}
# Only permit metadata names for runtime references with a public source
# counterpart. A source match is not evidence of a provided binary symbol.
RUNTIME = {
    '_panic': ('osfmk/kern/debug.c', 968),
    '_thread_tid': ('osfmk/kern/thread.c', 3040),
    '_current_thread': ('osfmk/arm64/machine_routines.c', 2383),
    '_cpu_number': ('osfmk/arm/cpu_common.c', 817),
    '_memcpy': ('osfmk/arm64/bcopy.s', 78), '_memmove': ('osfmk/arm64/bcopy.s', 79),
    '_bcopy': ('osfmk/arm64/bcopy.s', 70), '_bzero': ('osfmk/arm64/bzero.s', 51),
    '___bzero': ('osfmk/arm64/bzero.s', 52), '_memset': ('osfmk/arm64/bzero.s', 101),
    '___stack_chk_guard': ('libkern/stack_protector.c', 32),
    '___stack_chk_fail': ('libkern/stack_protector.c', 35),
    '___memcpy_chk': ('osfmk/device/subrs.c', 713),
    '___memmove_chk': ('osfmk/device/subrs.c', 722),
    '___memset_chk': ('osfmk/device/subrs.c', 732),
}
REQUIRED = {'___firehose_' + key for key in API}
REVERSE = {'___firehose_' + key for key in CALLBACKS}


def source_map(x, d):
    def has(raw, line, text):
        need(text.encode() in raw.splitlines()[line-1], 'source_anchor')
    pbx = d['libdispatch.xcodeproj/project.pbxproj'].splitlines()
    need(b'libfirehose_kernel.a' in pbx[1809] and b'library.static' in pbx[1810]
         and b'6E040C5F1C499B1B00411A2E' in pbx[1799] and
         b'6E040C5F1C499B1B00411A2E' in pbx[2428] and b'files = (' in pbx[2431]
         and b'firehose_buffer.c in Sources' in pbx[2432] and pbx[2433].strip()==b');',
         'product_single_source')
    need(b'INSTALL_PATH = /usr/local/lib/kernel/' in d['xcodeconfig/libfirehose_kernel.xcconfig'],
         'product_install_class')
    has(x['makedefs/MakeInc.def'], 859, '-lcc_kext')
    has(x['makedefs/MakeInc.def'], 860, '-lfirehose_kernel')
    has(x['makedefs/MakeInc.def'], 262, 'arm64e')
    has(x['makedefs/MakeInc.kernel'], 193, '$(LD_KERNEL_LIBS) $(LD_KERNEL_ARCHIVES)')
    # Check the *candidate* against the pinned public sources only.
    for line in (946,983):
        has(d[s.TU], line, 'mach_continuous_time();')
    has(x['osfmk/kern/clock.c'], 1727, 'mach_continuous_time(void)')
    need(x['osfmk/conf/files'].splitlines()[115].split()==[b'osfmk/kern/clock.c',b'standard']
         and x['config/Mach.exports'].splitlines()[30]==b'_mach_continuous_time', 'clock_anchors')
    h = d['os/firehose_buffer_private.h']
    for key, (decl, defn, source, call) in API.items():
        name = '__firehose_' + key + '('
        has(h, decl, name)
        has(d[s.TU], defn, name)
        has(x[source], call, name)
    for key, (decl, source, line) in CALLBACKS.items():
        name = '__firehose_' + key
        has(h, decl, name)
        has(x[source], line, name + ('(' if source==LOG else ' ='))
    for key, (decl, defn) in OTHER.items():
        has(d['src/firehose/firehose_buffer_internal.h'], decl, key[1:]+'(')
        has(d[s.TU], defn, key[1:]+'(')
    for key, (source, line) in RUNTIME.items():
        has(x[source], line, key+':' if source.endswith('.s') else key[1:])
    print('source_only=YES native_target=static c_sources=1 XNU_calls=5 callbacks=4 globals=2')
    print('reference=arm64 fallback_without_machine_map=arm64e fallback_match=NO')


def tool(key):
    p = Path(s.read(['/usr/bin/xcrun', '--sdk', 'iphoneos', '--find', key], 'find_'+key))
    need(p in (s.TOOLS/key, s.DEV/'usr/bin'/key, Path('/usr/bin')/key)
         and (p.resolve().is_relative_to(s.DEV.resolve()) or p.resolve()==Path('/usr/bin')/key),
         key+'_path')
    s.signed(p,key)
    return p


def slices(cc):
    # Inspect labels only, never extract or duplicate the installed runtime.
    resource = Path(s.read([cc, '-print-resource-dir'], 'resource_dir'))
    need(resource.parent==s.TOOLS.parent/'lib/clang' and
         re.fullmatch(r'[0-9]+(\.[0-9]+)*', resource.name), 'resource_path')
    lib = resource/'lib/darwin/libclang_rt.cc_kext_ios.a'
    need(lib.is_file() and lib.resolve().is_relative_to(s.DEV.resolve()) and
         8 < lib.stat().st_size <= 128 * 1024 * 1024, 'cc_kext_source')
    lipo = tool('lipo')
    archs = s.read([lipo, '-archs', lib], 'cc_kext_archs').split()
    need(0 < len(archs) <= 32 and len(set(archs))==len(archs), 'cc_kext_labels')
    def check(label):
        if label not in archs:
            return 0
        need(s.command([lipo, lib, '-verify_arch', label]).returncode==0, 'cc_kext_verify_'+label)
        return 1
    a, e, v8 = check('arm64'), check('arm64e'), check('arm64v8')
    print('cc_kext_ios_lipo=YES arm64='+str(a), 'arm64e='+str(e), 'arm64v8='+str(v8),
          'other='+str(len(archs)-a-e-v8), 'ABI_or_link_proven=NO')
    return bool(a)

def observe_unmapped(data, records, ordinals, sections, relocs, floor, ceiling):
    # Diagnostic only. A public source anchor is not a linked provider and
    # does not enter RUNTIME or the acceptance expression in report().
    unknown = set(records) - (REQUIRED|REVERSE|set(OTHER)|set(RUNTIME))
    if len(unknown) != 1:
        return
    key, = unknown
    cls, t, desc, _ = records[key]
    if cls != 'UND':
        return
    label = 'sha256:' + hashlib.sha256(key.encode('ascii')).hexdigest()
    if key == '_mach_continuous_time' and re.fullmatch(r'_[A-Za-z_][A-Za-z0-9_]{0,45}',key):
        label = '_mach_continuous_time'
    # Apple cctools mach-o/{loader.h,reloc.h,arm64/reloc.h}: section_64,
    # little-endian relocation_info, 24-bit symbol ordinal for r_extern only.
    # Count references, not executed instructions or linked destinations.
    bl = b = other = 0
    seen = set()
    limit = 65536
    need(len(relocs) == len(sections)-1 and 0 <= floor <= ceiling <= len(data),
         'observation_reloc_layout')
    first = min([off for off,n,_ in relocs if n] + [ceiling])
    for section, (off, n, flags) in zip(sections[1:], relocs):
        if not n:
            continue
        limit -= n
        need(limit >= 0 and floor <= off and off+8*n <= ceiling, 'observation_reloc_table')
        name, seg, base, span, pos = section
        for index in range(n):
            addr, bits = struct.unpack_from('<iI', data, off+8*index)
            if not bits & (1<<27) or bits & 0xffffff != ordinals[key]:
                continue
            if bits >> 28 != 2:
                other += 1
                continue
            # Mach-O ARM64_RELOC_BRANCH26 covers both B and BL. Read just
            # the six opcode bits of the matching original object instruction.
            need((bits >> 25)&3 == 2 and bits & (1<<24), 'observation_branch26_flags')
            need((seg.rstrip(b'\0'),name.rstrip(b'\0')) == (b'__TEXT',b'__text')
                 and flags&0xff == 0 and flags&0x80000400, 'observation_branch26_section')
            need(0 <= addr <= span-4 and (addr|base|pos)%4 == 0
                 and floor <= pos and pos+span <= first, 'observation_branch26_range')
            at = pos+addr
            need(at not in seen, 'observation_branch26_duplicate')
            seen.add(at)
            op = struct.unpack_from('<I',data,at)[0] >> 26
            need(op in (0b000101,0b100101), 'observation_branch26_opcode')
            if op == 0b100101:
                bl += 1
            else:
                b += 1
    print('unmapped_id='+label, 'kind=UND', 'n_type=%02x'%t, 'n_desc=%04x'%desc,
          'weak_ref='+str(int(bool(desc & 0x40))), 'ref_to_weak='+str(int(bool(desc & 0x80))))
    print('unmapped_reloc_text_branch26='+str(bl+b), 'BL='+str(bl), 'B='+str(b),
          'other_external='+str(other), 'provider_linked=NO observation_only=YES')


def symbols(data):
    # S70 object_check already enforces MH_OBJECT, CPU subtype 0, iOS deployment,
    # symbol bounds, all section records and the four original strong definitions.
    # Classify all externals again, including the fifth XNU call and reverse edges.
    need(len(data)>=32 and struct.unpack_from('<4I',data)==(0xfeedfacf,0x100000c,0,1),'mh_header')
    count, size = struct.unpack_from('<2I', data, 16)
    ordinals, relocs = {}, []
    pos, sections, table = 32, [None], None
    need(0<count<=128 and pos+size<=len(data),'mh_lc')
    for _ in range(count):
        kind, n = struct.unpack_from('<2I', data, pos)
        need(8<=n and pos+n<=32+size,'mh_command')
        if kind==0x19:
            ns = struct.unpack_from('<I', data, pos+64)[0]
            need(n==72+80*ns and ns<=255,'mh_sections')
            for j in range(ns):
                relocs.append(struct.unpack_from('<III',data,pos+72+80*j+56))
                sections.append(struct.unpack_from('<16s16sQQI',data,pos+72+80*j))
        if kind==2:
            need(n==24 and table is None,'mh_table')
            table = struct.unpack_from('<4I',data,pos+8)
        pos+=n
    need(pos==32+size and table is not None,'mh_layout')
    start, length, base, strings = table
    need(0<length<65536 and pos<=start and start+16*length<=base and
         0<strings and base+strings<=len(data),'mh_size')
    records = {}
    for i in range(length):
        offset,t,sect,desc,value = struct.unpack_from('<IBBHQ',data,start+16*i)
        if t & 0xe0 or not t & 1:
            continue
        need(offset<strings,'mh_name')
        end = data.find(b'\0',base+offset,base+strings)
        need(end>base+offset,'mh_nul')
        name = data[base+offset:end].decode('ascii')
        need(name not in records,'mh_duplicate')
        if t in (0xf,0x1f):
            need(0<sect<len(sections),'mh_section')
            section,seg,addr,span,fileoff = sections[sect]
            if name in REQUIRED|set(OTHER):
                need(section.rstrip(b'\0')==b'__text' and seg.rstrip(b'\0')==b'__TEXT'
                     and fileoff>=pos and fileoff+span<=len(data)
                     and addr<=value<addr+span and (value-addr)%4==0,'mh_code')
            cls = 'DEF'
        else:
            need(t==1 and sect==value==0,'mh_not_plain_undefined')
            cls = 'UND'
        ordinals[name] = i
        records[name] = cls,t,desc,value
    observe_unmapped(data, records, ordinals, sections, relocs, pos, start)
    return records


def report(records):
    # nlist.h: 0x40 N_WEAK_REF; 0x80 N_WEAK_DEF for definitions but
    # N_REF_TO_WEAK for undefineds. Report the actual flags, do not erase either.
    defs = {k for k,r in records.items() if r[0]=='DEF'}
    und = set(records)-defs
    weakdefs = {k for k in defs if records[k][2]&0x80}
    weakrefs = {k for k in und if records[k][2]&0x40}
    toweak = {k for k in und if records[k][2]&0x80}
    public = REQUIRED|REVERSE|set(OTHER)|set(RUNTIME)
    print('external_defs='+str(len(defs)), 'undefined='+str(len(und)),
          'weak_defs='+str(len(weakdefs)), 'weak_refs='+str(len(weakrefs)),
          'refs_to_weak='+str(len(toweak)), 'unmapped='+str(len(set(records)-public)))
    for key in sorted(set(records)&public):
        cls,t,desc,_ = records[key]
        print('symbol='+key, 'kind='+cls, 'n_type=%02x'%t, 'n_desc=%04x'%desc)
    print('XNU_calls_defined='+str(len(REQUIRED&defs))+'/5',
          'XNU_reverse_undefined='+str(len(REVERSE&und))+'/6',
          'runtime_undefined='+str(len(und&set(RUNTIME))), 'providers_linked=NO')
    return (defs==REQUIRED|set(OTHER) and REVERSE<=und<=REVERSE|set(RUNTIME)
            and not weakrefs|weakdefs|toweak and
            len(set(records[k][3] for k in defs))==len(defs))


def member(data, start):
    # Darwin ar, regular name or #1/N extended names; never extract members.
    header = data[start:start+60]
    need(len(header)==60 and header[58:]==b'\x60\n' and header[48:58].strip().isdigit(),
         'archive_header')
    name = header[:16].rstrip(b' ')
    body = start+60
    end = body+int(header[48:58])
    need(body<end<=len(data),'archive_length')
    if name.startswith(b'#1/'):
        need(name[3:].isdigit() and 0<int(name[3:])<=256 and body+int(name[3:])<end,
             'archive_long_name')
        endname = body+int(name[3:])
        name = data[body:endname].rstrip(b'\0')
        body = endname
    need(b'\0' not in name and (not end%2 or data[end:end+1]==b'\n'),'archive_padding')
    return name, data[body:end], end+(end%2)


def verify_archive(data, obj, name, defs):
    # See Apple cctools include/mach-o/ranlib.h. This bounded archive uses
    # 32-bit ranlib entries even though its one object is Mach-O 64.
    need(data.startswith(b'!<arch>\n') and len(data)<8*1024*1024,'archive_type')
    toc, index, header = member(data,8)
    need(toc in (b'__.SYMDEF', b'__.SYMDEF SORTED') and len(index)>=8,'archive_index')
    filename, payload, end = member(data,header)
    need(filename==name.encode('ascii') and end==len(data),'archive_members')
    pad = payload[len(obj):]
    need(payload[:len(obj)]==obj and len(pad)<8 and not pad.strip(b'\n\0'),'member_bytes')
    n = struct.unpack_from('<I',index)[0]
    need(n==8*len(defs) and 0<n<=8*1024 and 8+n<=len(index),'index_size')
    nstr = struct.unpack_from('<I',index,4+n)[0]
    strings = index[n+8:n+8+nstr]
    need(0<nstr==len(strings) and len(index)-8-n-nstr<8 and
         not index[n+8+nstr:].strip(b'\0\n'),'index_string_length')
    names = []
    for i in range(4,n+4,8):
        offset, target = struct.unpack_from('<2I',index,i)
        need(target==header and offset<nstr and (offset==0 or strings[offset-1]==0),'index_reference')
        finish = strings.find(b'\0',offset)
        need(finish>offset,'index_name')
        names.append(strings[offset:finish].decode('ascii'))
    need(len(set(names))==len(names) and set(names)==defs and
         (toc==b'__.SYMDEF' or names==sorted(names)), 'index_symbols')


def pack(root):
    tu, member_path, lib = root/'tu.o', root/'firehose_buffer.o', root/'libfirehose_kernel.a'
    need(not member_path.exists() and not lib.exists(),'existing_output')
    obj = tu.read_bytes()
    s.object_check(obj)
    records = symbols(obj)
    mapped = report(records)
    tu.rename(member_path)
    p = s.command([tool('libtool'), '-static', '-o', lib, member_path],30)
    need(not p.returncode and not p.stdout and not p.stderr,'archive_libtool')
    need(lib.is_file() and not lib.is_symlink() and 0<lib.stat().st_size<8*1024*1024 and
         member_path.read_bytes()==obj,'archive_output')
    defs = {name for name,rec in records.items() if rec[0]=='DEF'}
    verify_archive(lib.read_bytes(),obj,member_path.name,defs)
    print('archive_index=PASS members=1 unchanged_object=YES indexed='+str(len(defs)),
          'verified_map='+('YES' if mapped else 'NO'))
    return mapped


def main():
    need(sys.version_info>=(3,9),'python')
    os.umask(0o077)
    plan = s.load_plan()
    cc,un,platform = s.host()
    with tempfile.TemporaryDirectory(prefix='single-archive-') as temp:
        root = Path(temp).resolve()
        need(re.fullmatch(r'/[A-Za-z0-9_./+-]+',str(root)), 'scratch_path')
        s.ENV['HOME']=s.ENV['TMPDIR']=str(root)
        os.chdir(root)
        try:
            xraw = s.fetch('xnu')
            xnu,dispatch = s.sources(plan,lambda k: xraw if k=='xnu' else s.fetch(k))
            source_map(s.select('xnu',xraw,REFS),dispatch)
            inventory = s.project(root,un,plan,xnu,dispatch)
            print('phase=original_compile_only')
            s.smoke(root,cc,platform,inventory)
            print('phase=archive_and_runtime_metadata')
            mapped = pack(root)
            arm64 = slices(cc)
            s.verify_files(inventory)
            need(mapped,'symbol_map')
            need(arm64,'runtime_missing_exact_arm64_label')
            print('archive=PASS strong_API=5 reverse_imports=6 cc_kext_arm64_label=YES',
                  'product_build=NO kernel_link=NO execution=NO')
        finally:
            os.chdir(root.parent)


if __name__=='__main__':
    try:
        main()
    except subprocess.TimeoutExpired:
        print('STOP=tool_deadline')
        sys.exit(1)
    except Exception:
        print('STOP=unexpected_tool_or_io_error')
        sys.exit(1)
