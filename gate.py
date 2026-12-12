#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Local, opt-in Apple compiler qualification for the unmodified XNU 8796 PE TU."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
import time

DEADLINE = time.monotonic() + 150

REV = 'c54f35ca767986246321eb901baf8f5ff7923f6a'
TREE = '7416d31214cb8928ebf3a9941488cef5705b8fe7376510cd5e44d1f1a1f6c1bb'
PE = 'pexpert/gen/device_tree.c'
PIN = 'd0bd1085f269fd5e6661836c59e7eb87fd2463deb5bb0ab400590c03ac7a0ca1'
CONFIG = {
    'osfmk': '98529fb0fc00804e5f0b66744d9903bee21ba806a7f5d0cad001c1c2d9b4d13e',
    'pexpert': '2f7f92382be7405907453a89bd9bae533c510d2d6bfa839c9f26b97ee82d0988',
    'pexpert/meta_features.h': '62ecb94a329a3f40bb8ba1ce1445019b7fc8ef5e9a589cf6aea34c01c7a9926e',
    'osfmk/mach_assert.h': 'a39983b09d4fab2f28a22ecaa9c8da5d4b991552aa9302967aa300d596ceb179',
}
TARGET = '-target arm64-apple-ios16.5 -march=armv8-a -mkernel -ffreestanding -nostdinc'.split()
FLAGS = (
    '-fno-builtin -fno-common -ftrivial-auto-var-init=zero -fstack-protector-strong -Oz '
    '-DKERNEL=1 -DPRIVATE=1 -DAPPLE=1 -DKERNEL_PRIVATE=1 -DXNU_KERNEL_PRIVATE=1 '
    '-DXNU_TARGET_OS_IOS -DXNU_PLATFORM_iPhoneOS -DARM64_BOARD_CONFIG_BCM2837 '
    '-DPAGE_SIZE_FIXED -DVM_KERNEL_LINK_ADDRESS=0xfffffff007004000 '
    '-DCURRENT_MACHINE_CONFIG_LC=bcm2837 -D__API__=v4 -D__MACHO__=1 -DXNU_KERN_EVENT_DATA_IS_VLA'
).split()
PROBES = {
    '__builtin_xnu_type_summary': 'const unsigned mask = __builtin_xnu_type_summary(struct Record);',
    '__builtin_xnu_type_signature': 'const char *const sig = __builtin_xnu_type_signature(struct Record);',
    '__builtin_xnu_types_compatible': '_Static_assert(__builtin_xnu_types_compatible(struct Record, struct Record), "equal types"); int same;',
    'xnu_usage_semantics': 'typedef unsigned long Scalar __attribute__((xnu_usage_semantics("data"))); Scalar scalar;',
}
EXPORT = ('SecureDTInit', 'SecureDTLookupEntry', 'SecureDTGetProperty',
          'SecureDTEnterEntry', 'SecureDTExitEntry', 'SecureDTRestartEntryIteration')

class Failure(Exception):
    pass

def check(value):
    if not value:
        raise Failure()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def emit(key, value):
    print(key + ': ' + value, flush=True)

def run(argv, where=None, data=b'', env=None):
    remaining = DEADLINE - time.monotonic()
    check(remaining > 0)
    result = subprocess.run(argv, cwd=where, env=env, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=min(remaining,60), check=False)
    check(result.returncode == 0)
    return result.stdout

def verify_tree(src):
    # Reject unexpected sources, missing headers, symlinks and changes before executing host tools.
    check(src.is_dir() and not re.search(r'[^a-zA-Z0-9_./+-]',str(src)))
    paths = []
    for here, dirs, files in os.walk(src):
        if Path(here) == src and '.git' in dirs:
            dirs.remove('.git')
        check(not any((Path(here)/p).is_symlink() for p in dirs+files))
        paths.extend((Path(here)/p).relative_to(src) for p in files)
    check(len(paths) == 4995)
    h = hashlib.sha256()
    for p in sorted(paths):
        check((src/p).is_file())
        h.update(p.as_posix().encode()+b'\0'+hashlib.sha256((src/p).read_bytes()).digest())
    check(h.hexdigest() == TREE and sha((src/PE).read_bytes()) == PIN)

def prepare(src, base, host_cc, host_flags=()):
    # Only fixed step IDs; never expose native diagnostics, arguments or paths.
    # Emit before each operation so the last marker also survives timeouts.
    emit('config step','workdir')
    cfg = src/'SETUP/config'
    build = base/'obj/SETUP/config'
    build.mkdir(parents=True)
    emit('config step','bison')
    run(['bison','-y','-d','-o','parser.c', cfg/'parser.y'], build)
    emit('config step','flex')
    run(['flex','--header-file=lexer.yy.h','-o','lexer.yy.c',cfg/'lexer.l'], build)
    emit('config step','host-cc')
    run([host_cc,*host_flags,'-O0','-fcommon','-DYY_NO_INPUT','-I.','-I'+str(cfg),
         *(cfg/(name+'.c') for name in ('externs','main','mkheaders','mkioconf','mkmakefile','openp','searchp')),
         'lexer.yy.c','parser.c','-o','config'], build)
    generated = base/'generated'
    vectors = {}
    for component in ('osfmk','pexpert','bsd'):
        emit('config step','workdir-'+component)
        output = generated/component
        output.mkdir(parents=True)
        inv = src/component/'conf'
        env = dict(os.environ, SRCROOT=str(src), OBJROOT=str(base/'obj'), SOURCE=str(inv))
        emit('config step','doconf-'+component)
        run(['tcsh','-f',cfg/'doconf','-verbose','-c','-cpu','arm64','-soc','bcm2837',
             '-platform','iPhoneOS','-d',output,'-s',inv,'-m',src/'config','DEVELOPMENT'],base,env=env)
        if component in CONFIG:
            emit('config step','vector-parse-'+component)
            lines = [s.split('=',1)[1] for s in (output/'Makefile').read_text().splitlines()
                     if re.match(r'^export\s+CONFIG_DEFINES\s*=',s)]
            check(len(lines) == 1)
            vector = shlex.split(lines[0])
            emit('config step','vector-hash-'+component)
            check(sha(b''.join(x.encode()+b'\0' for x in vector)) == CONFIG[component])
            vectors[component] = vector
    for rel, digest in CONFIG.items():
        if rel.endswith('.h'):
            emit('config step','header-meta-features' if rel == 'pexpert/meta_features.h'
                 else 'header-mach-assert')
            check(sha((generated/rel).read_bytes()) == digest)
    emit('config step','header-exports')
    headers = base/'export/san'
    headers.mkdir(parents=True)
    for subdir, names in [('memory','kasan kasan-classic kasan-tbi ubsan_minimal memintrinsics'),
                          ('coverage','kcov kcov_data kcov_ksancov kcov_ksancov_data kcov_stksz kcov_stksz_data')]:
        for name in names.split():
            original = src/'san'/subdir/(name+'.h')
            check(original.is_file())
            (headers/original.name).symlink_to(original)
    inc = [headers.parent,generated/'pexpert',generated/'osfmk',generated/'bsd',
           *(src/name for name in ('pexpert','osfmk','libkern','bsd','iokit','.','EXTERNAL_HEADERS','osfmk/libsa'))]
    return [*TARGET,*FLAGS,*('-I'+str(x) for x in inc),*vectors['pexpert'],
            '-DPEXPERT_KERNEL_PRIVATE=1','-include',generated/'pexpert/meta_features.h',
            '-include',generated/'osfmk/mach_assert.h','-include','stddef.h']

def sections(obj):
    blob = obj.read_bytes()
    magic,cpu,_,kind,ncmds,sz = struct.unpack_from('<6I',blob)
    check((magic,cpu,kind) == (0xfeedfacf,0x100000c,1))
    at = 32
    answer = {}
    check(at+sz <= len(blob))
    for _ in range(ncmds):
        cmd,n = struct.unpack_from('<II',blob,at)
        check(n >= 8 and at+n <= 32+sz)
        if cmd == 0x19:
            count, = struct.unpack_from('<I',blob,at+64)
            check(72+80*count == n)
            for i in range(count):
                sect,_,_,size,off = struct.unpack_from('<16s16sQQI',blob,at+72+80*i)
                name = sect.rstrip(b'\0')
                if name == b'__kalloc_type':
                    check(size > 0 and off >= 32+sz and off+size <= len(blob))
                answer[name] = size
        at += n
    check(at == 32+sz)
    return answer

def capability(name, statement, cc, work):
    feature = '__has_attribute' if name == 'xnu_usage_semantics' else '__has_builtin'
    code = ('#if !defined(__apple_build_version__) || !'+feature+'('+name+')\n#error capability\n#endif\n'
            'struct Record { int *next; long count; };\n'+statement+'\n')
    obj = work/(name+'.o')
    run([cc,*TARGET,'-DKERNEL=1','-Werror=ignored-attributes','-Werror=unknown-attributes',
         '-x','c','-c','-','-o',obj],work,code.encode())
    sections(obj)

def pairing(mac, version, build):
    n = tuple(int(part) for part in mac.split('.'))
    return ((n[0],version) in ((13,'14.3.1'),(14,'15.4'))
            or ((15,3) <= n < (16,) and (version,build) == ('16.4','16F6')))

def macos_host_flags():
    # Only SETUP/config is a native macOS program. Keep the XNU TU freestanding.
    dev = Path(os.environ.get('DEVELOPER_DIR',''))
    lines = run(['/usr/bin/xcrun','--sdk','macosx','--show-sdk-path']).decode().splitlines()
    check(dev.is_absolute() and len(lines) == 1 and Path(lines[0]).is_absolute())
    try:
        sdk = Path(lines[0]).resolve(strict=True)
    except RuntimeError:  # symlink loop on Python < 3.13
        raise Failure() from None
    check(sdk.parent == dev/'Platforms/MacOSX.platform/Developer/SDKs' and sdk.is_dir()
          and re.fullmatch(r'MacOSX(?:[0-9]+(?:\.[0-9]+)*)?\.sdk',sdk.name))
    return ('-isysroot',sdk)

def apple(xcode):
    check(sys.platform == 'darwin' and xcode.is_dir())
    dev = (xcode/'Contents/Developer').resolve(strict=True)
    # No SDK/toolchain selection inherited; do not change global xcode-select.
    safe = {k:os.environ[k] for k in ('HOME','TMPDIR') if k in os.environ}
    os.environ.clear()
    os.environ.update(safe)
    os.environ.update(DEVELOPER_DIR=str(dev), PATH='/usr/bin:/bin:/usr/sbin:/sbin', LC_ALL='C')
    mac = run(['/usr/bin/sw_vers','-productVersion']).decode().strip()
    version = run(['/usr/bin/xcodebuild','-version']).decode()
    m = re.fullmatch(r'Xcode ([0-9.]+)\nBuild version ([a-zA-Z0-9]+)\s*',version)
    check(m and re.fullmatch(r'[0-9.]+',mac))
    emit('macOS',mac)
    emit('Xcode',m[1]+' '+m[2])
    check(pairing(mac,m[1],m[2]))
    def find(tool):
        binary = Path(run(['/usr/bin/xcrun','--find',tool]).decode().strip()).resolve(strict=True)
        check(dev in binary.parents)
        return binary
    cc = find('clang')
    run(['/usr/bin/codesign','--verify','--strict','-R=anchor apple',cc])
    emit('Apple signature','PASS')
    compiler = run([cc,'--version']).decode()
    m = re.match(r'Apple clang version ([0-9.]+) \(clang-([0-9.]+)\)',compiler)
    check(m)
    emit('Apple Clang',m[1]+' '+m[2])
    try:
        find('iig')
    except (Failure,OSError,subprocess.SubprocessError):
        emit('iig lookup','NOT FOUND')
    else:
        emit('iig lookup','FOUND (not tested)')
    return cc

ERR = (Failure,OSError,ValueError,struct.error,subprocess.SubprocessError)

def main():
    arg = argparse.ArgumentParser(description=__doc__)
    modes = arg.add_mutually_exclusive_group(required=True)
    modes.add_argument('--xcode',type=Path)
    modes.add_argument('--preflight-only',type=Path,metavar='CLANG')
    arg.add_argument('--xnu',type=Path)
    args = arg.parse_args()
    stage = 'environment'
    try:
        with tempfile.TemporaryDirectory(prefix='xnu-tu-',dir='/tmp') as tmp:
            base = Path(tmp).resolve()
            if args.xcode:
                stage = 'Apple toolchain'
                cc = apple(args.xcode.resolve())
                ok = True
                for name, statement in PROBES.items():
                    try:
                        capability(name,statement,cc,base)
                    except ERR:
                        emit(name,'FAIL')
                        ok = False
                    else:
                        emit(name,'PASS')
                if not ok or not args.xnu:
                    emit('unchanged TU','SKIP')
                    return 2 if not ok else 3
                host = cc
            else:
                check(args.xnu is not None)
                cc = args.preflight_only.resolve(strict=True)
                host = shutil.which('cc')
                check(host)
                emit('Apple capabilities','NOT TESTED')
            stage = 'source pin'
            src = args.xnu.resolve(strict=True)
            verify_tree(src)
            emit(stage,'PASS')
            stage = 'config tools'
            check(all(shutil.which(t) for t in ('m4','bison','flex','tcsh','unifdef')))
            stage = 'macOS host SDK'
            host_flags = macos_host_flags() if args.xcode else ()
            stage = 'generated configuration'
            flags = prepare(src,base,host,host_flags)
            emit(stage,'PASS')
            if args.preflight_only:
                stage = 'preprocessing only'
                pp = run([cc,*flags,'-E','-P',src/PE],base)
                check(all(name.encode() in pp for name in EXPORT))
                check(all(name in pp for name in (b'__kalloc_type',b'zalloc_flags',b'zfree')))
                check(sha((src/PE).read_bytes()) == PIN)
                emit(stage,'PASS')
                emit('Apple TU','NOT TESTED')
                return 0
            stage = 'unchanged TU compilation'
            obj = base/'secure_dt.o'
            run([cc,*flags,'-c',src/PE,'-o',obj],base)
            check(sha((src/PE).read_bytes()) == PIN)
            emit(stage,'PASS')
            stage = 'ARM64 Mach-O and typed metadata'
            check(sections(obj).get(b'__kalloc_type',0)>0)
            table = run(['/usr/bin/xcrun','nm','-g',obj],base).decode()
            check(all(re.search(r'\bT _'+s+r'$',table,re.M) for s in EXPORT))
            check(all(re.search(r'\bU _'+s+r'$',table,re.M) for s in ('zalloc_flags','zfree')))
            emit(stage,'PASS')
            emit('full compiler gate','PASS')
            return 0
    except ERR:
        emit(stage,'FAIL')
        return 1

if __name__ == '__main__':
    sys.exit(main())
