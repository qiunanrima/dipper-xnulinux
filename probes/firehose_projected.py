#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""One isolated TU only; not XNU installhdrs or a production SDK layout.
No SDK files or outputs are copied out. Never links or executes target code.
"""
import hashlib, io, json, os, re, struct, subprocess, sys, tarfile, tempfile, time
from pathlib import Path

DEV = Path('/Applications/Xcode_16.4.app/Contents/Developer')
TOOLS = DEV / 'Toolchains/XcodeDefault.xctoolchain/usr/bin'
PLAN = 'b75c475ecf33c373158254dab1647639e5360fc422b49a47d8109860caee934f'
# Packed length, SHA256, member count, expanded bytes, revision; no floating refs.
ARCHIVES = {
    'xnu': (14694295, '9d6462188686400a396f4e4eeffb0560a2115a0b58fc4315ea1a097155e5804c',
            5329, 70366487, 'c54f35ca767986246321eb901baf8f5ff7923f6a'),
    'libdispatch': (595588, 'd04fa833b593601c393af9b2c5e1540ec19df88ccbc4b6c6769b466f07f3f3f5',
                    236, 2858312, 'dd908a5584b26fb010182bf7be8826037583631d'),
}
# Source IDs for the supplemental XNU INCFLAGS_EXTERN subset and dispatch target.
DM={
 "src/firehose/firehose_buffer.c": "0ee56b3f2222ec9e94dfa5bd82a2238d800341721d8a281806350b161ca0d34a",
 "src/firehose/firehose_buffer_internal.h": "bd1cfc65f04a4dccda16e0eb82d127ff7e61ad34cc848b7517e049cc2d221ad5",
 "src/firehose/firehose_inline_internal.h": "5f91eae2e2613a49527747cfd898dcc7e82e73eae603d3a82c282841639eb32e",
 "os/firehose_buffer_private.h": "b1da2269d930974d1fb122d90446534553829dc2a3b090b3d0ea0813fd95dd45",
 "xcodeconfig/libfirehose_kernel.xcconfig": "4143969c40a43fe7d135ee296ab760c2a9449dc379c113506bc0d663d40d6072",
 "libdispatch.xcodeproj/project.pbxproj": "1853f837609b3198e23e87ae74ca9955697cc79ae6c1bff8457ec2ecb788599d",
}
EXT={
 "Availability.h": "9f2368b50f303c6f8313010e33323c52f385fe1a8f281746329f7f736a41f1ae",
 "AvailabilityInternal.h": "b9a1e937266c181b8c61c6da7853303d811f3eeb2f65f9ea9fa1e97db0626aa3",
 "ptrcheck.h": "d7ecac4ed69d6cd811c7e33468040debad9b50dfb0a40cf5679f242531bc32a9",
 "stdarg.h": "570766173e061aed683fd4e1d1583f8d81b1f9ef5b245d4ec602c578ee31a006",
 "stdatomic.h": "abd6465a972192f3158f1ba9650304ad4210a134322ca4dc3e0179e91b5d26e0",
 "stddef.h": "e25557850984df7eefe30cd7c69d88172f551bad5098726597a6dddb12db49da",
}

TU = 'src/firehose/firehose_buffer.c'
TARGET = 'TargetConditionals.h'
DEADLINE = time.monotonic() + 255
ENV = dict(PATH='/usr/bin:/bin:/usr/sbin:/sbin', LC_ALL='C', DEVELOPER_DIR=str(DEV))

def need(ok, label):
    if not ok:
        print('STOP=' + label)
        raise SystemExit(1)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def command(args, limit=10):
    remaining = DEADLINE - time.monotonic()
    need(remaining > 0, 'time_bound')
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, env=ENV,
                          timeout=min(remaining, limit))

def read(args, label):
    p = command(args)
    need(p.returncode == 0, label)
    return p.stdout.decode().strip()

def signed(p, label):
    read(['/usr/bin/codesign', '--verify', '-R', '=anchor apple', p], 'signature_' + label)

def host():
    need(sys.platform == 'darwin' and os.uname().machine == 'arm64', 'host')
    signed('/usr/bin/xcrun', 'xcrun')
    xb = DEV / 'usr/bin/xcodebuild'
    signed(xb, 'xcodebuild')
    need(read([xb, '-version'], 'xcode') == 'Xcode 16.4\nBuild version 16F6', 'xcode_identity')
    xr = ['/usr/bin/xcrun', '--sdk', 'iphoneos']
    sdk = Path(read(xr + ['--show-sdk-path'], 'sdk_path'))
    root = DEV / 'Platforms/iPhoneOS.platform/Developer/SDKs'
    need(sdk.parent == root and sdk.name in ('iPhoneOS.sdk','iPhoneOS18.5.sdk')
         and sdk.is_dir() and sdk.resolve().parent == root.resolve()
         and read(xr + ['--show-sdk-version'], 'sdk_version') in ('18.5','18.5.0'), 'sdk_identity')
    sdk = sdk.resolve()
    platform = sdk / 'usr/include' / TARGET
    need(platform.is_file() and platform.resolve().is_relative_to(sdk)
         and 0 < platform.stat().st_size <= 1024 * 1024, 'sdk_platform_header')
    cc = Path(read(xr + ['--find','clang'], 'find_clang'))
    need(cc == TOOLS/'clang' and cc.resolve().is_relative_to(DEV.resolve()), 'compiler_path')
    signed(cc, 'clang')
    un = Path(read(xr + ['--find','unifdef'], 'find_unifdef'))
    allowed = [TOOLS/'unifdef', DEV/'usr/bin/unifdef', Path('/usr/bin/unifdef')]
    need(un in allowed and (un.resolve().is_relative_to(DEV.resolve()) or
                            un.resolve() == Path('/usr/bin/unifdef')), 'unifdef_path')
    signed(un, 'unifdef')
    v = command([un,'-V'])
    need(v.returncode == 0 and re.search(rb'\bunifdef-2\.12\b', v.stdout+v.stderr), 'unifdef_version')
    print('apple_signed_tools=YES xcode=16.4_16F6 iphoneos=18.5 unifdef=2.12 platform_header=YES')
    return cc, un, platform.resolve()

def load_plan():
    data = Path(__file__).with_name('firehose_headers_8796.json').read_bytes()
    need(len(data)==42716 and sha(data)==PLAN, 'manifest_identity')
    m = json.loads(data)
    need(set(m)=={'headers','rules'} and set(m['rules'])=={'private','usr_local'}, 'manifest_keys')
    for flags in m['rules'].values():
        need(len(flags)==26 and all(re.fullmatch(r'-[DU][A-Za-z0-9_]+',f) for f in flags),
             'manifest_rules')
    sel = m['headers']
    need(len(sel)==len(set(s[0] for s in sel.values()))==186 and
         sum(k.startswith('kf/') for k in sel)==183, 'manifest_count')
    for dest,(source,before,after) in sel.items():
        need(dest.startswith(('kf/','firehose/')) and Path(dest).name==Path(source).name
             and all(re.fullmatch(r'[a-zA-Z0-9_+./-]+\.h',p) and not p.startswith('/')
                     and '..' not in Path(p).parts for p in (source,dest))
             and all(re.fullmatch('[a-f0-9]{64}',h) for h in (before,after)), 'manifest_member')
    return m

def fetch(name):
    length, _, _, _, rev = ARCHIVES[name]
    url = 'https://codeload.github.com/apple-oss-distributions/' + name + '/tar.gz/' + rev
    p = command(['/usr/bin/curl','-q','--proto','=https','--silent','--fail','--max-time','45',
                 '--max-filesize',str(length),url], 50)
    need(p.returncode==0, name+'_download')
    return p.stdout

def select(name, data, wanted):
    size, h, count, expanded, rev = ARCHIVES[name]
    need(len(data)==size and sha(data)==h, name+'_archive_identity')
    found, seen, total = {}, set(), 0
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
        for item in tar:
            parts=item.name.split('/')
            need(parts[0]==name+'-'+rev and len(item.name)<=140 and len(seen)<count and
                 all(re.fullmatch('[A-Za-z0-9_+.@-]+',p) and p not in ('.','..') for p in parts)
                 and item.name.lower() not in seen, 'archive_name')
            seen.add(item.name.lower())
            if item.isdir():
                continue
            total+=item.size
            need(item.isfile() and item.mode in (0o664,0o775) and 0<=item.size<=2700000 and
                 len(parts)>1 and total<=expanded, 'archive_member')
            key='/'.join(parts[1:])
            if key in wanted:
                with tar.extractfile(item) as f:
                    payload=f.read()
                need(len(payload)==item.size and sha(payload)==wanted[key], name+'_source_identity')
                found[key]=payload
    need(total==expanded and len(seen)==count and set(found)==set(wanted), name+'_selection')
    return found

def write(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open('xb') as f:
        f.write(data)
    p.chmod(0o400)
    return p

def sources(m, getter):
    xnu={row[0]:row[1] for row in m['headers'].values()}
    xnu.update({'EXTERNAL_HEADERS/'+k:v for k,v in EXT.items()})
    need(len(xnu)==192, 'source_count')
    return select('xnu',getter('xnu'),xnu), select('libdispatch',getter('libdispatch'),DM)

def project(root, un, m, xnu, dispatch):
    # Pinned make -n recipe and per-header hashes from original Apple XNU
    # MakeInc.rule:63-89, MakeInc.def:1047-1068 (iPhoneOS, ARM64).
    # No host, XNU or target build script is executed from either tarball.
    inventory={}
    for num,(dst,(src,_,wanted)) in enumerate(sorted(m['headers'].items()),1):
        tool_input=write(root/'original'/src,xnu[src])
        rule='private' if dst.startswith('kf/') else 'usr_local'
        p=command([un,*m['rules'][rule],tool_input],4)
        need(p.returncode in (0,1) and not p.stderr, 'unifdef_error_'+str(num))
        need(sha(p.stdout)==wanted, 'unifdef_digest_'+str(num))
        inventory[write(root/dst,p.stdout)]=wanted
    for key,h in EXT.items():
        inventory[write(root/'external'/key,xnu['EXTERNAL_HEADERS/'+key])]=h
    for key,h in DM.items():
        if key.endswith(('.h','.c')):
            inventory[write(root/'dispatch'/key,dispatch[key])]=h
    need(len(inventory)==196, 'staged_sources')
    verify_files(inventory)
    print('pinned_projection=186/186 external_xnu=6 dispatch_headers=3 source_tu=1')
    return inventory

def verify_files(inventory):
    need(all(p.is_file() and not p.is_symlink() and sha(p.read_bytes())==h
             for p,h in inventory.items()), 'source_changed')

def evidence(root, inventory, platform, diag):
    # Only count files. Never print an SDK path, an arbitrary identifier or a raw diagnostic.
    tu=root/'dispatch'/TU
    trace={Path(s.split(' ',1)[1]).resolve() for s in diag.splitlines() if re.match(r'^\.+ /',s)}
    known=set(inventory)-{tu}
    need(trace<=known|{platform}, 'unapproved_include')
    projected={p for p in known if p.is_relative_to(root/'kf') or p.is_relative_to(root/'firehose')}
    extras={p for p in known if p.is_relative_to(root/'external')}
    local=known-projected-extras
    print('observed_projection='+str(len(trace&projected)), 'external='+str(len(trace&extras)),
          'dispatch='+str(len(trace&local)), 'platform='+str(int(platform in trace)))
    return trace

def diagnostic(stderr, root, inventory, platform):
    lines=[s for s in stderr.splitlines() if 'error:' in s]
    line=lines[0] if lines else ''
    kind='other'
    for token,label in (('file not found','missing_header'),('unknown type name','unknown_type'),
                        ('undeclared','undeclared'),('static assertion','static_assert'),
                        ('expected','syntax'),('incompatible','incompatible'),('unsupported','unsupported'),
                        ('no such file','tool_file'),('redefinition','redefinition')):
        if token in line:
            kind=label
            break
    lookup={str(p):str(p.relative_to(root)) for p in inventory}
    lookup.update({str(platform):'platform', str(root/'platform'/TARGET):'platform'})
    location=re.match(r'^(.*?):([0-9]{1,7}):[0-9]{1,7}: (?:fatal )?error:',line)
    name=lookup.get(location.group(1),'other') if location else 'other'
    pos=location.group(2) if location and name not in ('platform','other') else 'NA'
    print('compile=FAILED errors='+str(len(lines)), 'class='+kind, 'public_input='+name, 'line='+pos)
    if kind=='missing_header':
        key=re.search(r"'([^']+)' file not found",line)
        candidate=key.group(1) if key else ''
        explicit={TARGET,*EXT}
        explicit.update(str(x.relative_to(root/'kf')) for x in inventory if x.is_relative_to(root/'kf'))
        explicit.update(x.name for x in inventory if x.is_relative_to(root/'firehose'))
        print('missing='+ (candidate if candidate in explicit else 'outside_allowlist'))

def object_check(data):
    # ARM64 MH_OBJECT only. Check iOS target, section and actual nlist values;
    # no execution, linking or artificial satisfaction of undefined references.
    need(32<len(data)<=4*1024*1024, 'object_size')
    magic,cputype,subtype,ft,ncmds,sz,_,_=struct.unpack_from('<8I',data)
    need((magic,cputype,subtype,ft)==(0xfeedfacf,0x100000c,0,1) and
         0<ncmds<=128 and 32+sz<=len(data), 'object_identity')
    i=32
    sections=[None]
    symtab=None
    version=None
    for _ in range(ncmds):
        need(i+8<=32+sz,'command_header')
        command_id,size=struct.unpack_from('<2I',data,i)
        need(size>=8 and size%8==0 and i+size<=32+sz,'command_range')
        if command_id==0x19:
            need(size>=72,'segment_size')
            count=struct.unpack_from('<I',data,i+64)[0]
            need(size==72+80*count and count<=255,'segment_sections')
            for n in range(count):
                off=i+72+80*n
                name,seg,addr,length,fileoff=struct.unpack_from('<16s16sQQI',data,off)
                sections.append((name.rstrip(b'\0'),seg.rstrip(b'\0'),addr,length,fileoff))
        elif command_id==2:
            need(size==24 and symtab is None,'one_symtab')
            symtab=struct.unpack_from('<4I',data,i+8)
        elif command_id==0x32:
            need(size>=24 and version is None,'one_platform')
            version=struct.unpack_from('<2I',data,i+8)
        i+=size
    need(i==32+sz and version==(2,0x100500) and symtab is not None, 'ios16_5_object')
    sym,nsyms,strings,strlen=symtab
    need(0<nsyms<65536 and 32+sz<=sym and sym+16*nsyms<=strings and
         0<strlen and strings+strlen<=len(data), 'symbol_range')
    names=[b'___firehose_buffer_tracepoint_reserve', b'___firehose_buffer_tracepoint_flush',
           b'___firehose_buffer_create', b'___firehose_merge_updates']
    verified={}
    for n in range(nsyms):
        offset,flags,sec,desc,value=struct.unpack_from('<IBBHQ',data,sym+n*16)
        need(offset<strlen,'symbol_name_range')
        end=data.find(b'\0',strings+offset,strings+strlen)
        need(end>=0,'symbol_name_end')
        symbol=data[strings+offset:end]
        if symbol not in names:
            continue
        need(symbol not in verified and flags in (0x0f,0x1f) and desc&0x80==0
             and 0<sec<len(sections),'definition_flags')
        section,segment,addr,length,fileoff=sections[sec]
        need(section==b'__text' and segment==b'__TEXT' and addr<=value<addr+length
             and 32+sz<=fileoff and fileoff+length<=len(data) and (value-addr)%4==0,'definition_section')
        verified[symbol]=value
    need(set(verified)==set(names) and len(set(verified.values()))==4,'four_functions')

def compile_tu(root, cc):
    # This matches the public target's explicit xcconfig flags (duplicate retained).
    # iOS 16.5 is a reference triple. This is not the full xcodebuild invocation.
    dirs=[root/s for s in ('dispatch','kf','firehose','external','platform')]
    return command([cc,'-target','arm64-apple-ios16.5','-mkernel','-nostdinc','-Wno-packed',
                    '-DKERNEL=1','-DDISPATCH_USE_DTRACE=0','-DOS_ATOMIC_CONFIG_MEMORY_ORDER_DEPENDENCY=1',
                    '-DOS_ATOMIC_CONFIG_MEMORY_ORDER_DEPENDENCY=1','-DOS_ATOMIC_CONFIG_STARVATION_FREE_ONLY=0',
                    *['-I'+str(d) for d in dirs],'-fno-color-diagnostics','-H','-MD','-MF',root/'tu.d',
                    '-MT','tu.o','-c',root/'dispatch'/TU,'-o',root/'tu.o'],45)

def smoke(root, cc, platform, inventory):
    # The only SDK input is a symbolic reference to the installed regular header.
    # No SDK directory is an include root. No SDK contents are copied or printed.
    mount=root/'platform'
    mount.mkdir()
    link=mount/TARGET
    link.symlink_to(platform)
    need(link.resolve(strict=True)==platform and list(mount.iterdir())==[link], 'isolated_platform')
    print('scope=experimental_single_TU target=arm64_apple_ios16_5 kernel=NO link=NO')
    p=compile_tu(root,cc)
    diag=p.stderr.decode(errors='replace')
    verify_files(inventory)
    need(link.resolve(strict=True)==platform, 'platform_link_changed')
    trace=evidence(root,inventory,platform,diag)
    if p.returncode:
        diagnostic(diag,root,inventory,platform)
        raise SystemExit(1)
    need(not p.stdout and 'error:' not in diag and platform in trace,'compiler_evidence')
    # A successful source smoke also requires the entire audited header set.
    # Report differences as differences, not as a successful match.
    obj=root/'tu.o'
    need(obj.is_file() and not obj.is_symlink() and obj.stat().st_size<=4*1024*1024,'object_missing')
    object_check(obj.read_bytes())
    print('object=ARM64_MH_OBJECT target=ios16_5 reserve=1 flush=1 create=1 merge=1')
    dep=(root/'tu.d').read_text()
    deps=[Path(v) for v in dep.replace('\\\n',' ').split()[1:]]
    need(dep.startswith('tu.o:') and all(f.is_absolute() for f in deps) and
         {f.resolve(strict=True) for f in deps}==trace|{root/'dispatch'/TU},'dependency_trace')
    need(trace==set(inventory)-{root/'dispatch'/TU}|{platform},'header_set_changed')
    print('exact_header_set=YES compile=PASS warnings='+str(diag.count('warning:'))+
          ' archive=NO link=NO execution=NO installhdrs=NO')

def main():
    need(sys.version_info>=(3,9),'python')
    os.umask(0o077)
    plan=load_plan()
    cc,un,platform=host()
    with tempfile.TemporaryDirectory(prefix='public-tu-') as temp:
        root=Path(temp).resolve()
        need(re.fullmatch(r'/[A-Za-z0-9_./+-]+',str(root)), 'scratch_path')
        ENV['HOME']=ENV['TMPDIR']=str(root)
        os.chdir(root)
        try:
            xnu,dispatch=sources(plan,fetch)
            inventory=project(root,un,plan,xnu,dispatch)
            smoke(root,cc,platform,inventory)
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
