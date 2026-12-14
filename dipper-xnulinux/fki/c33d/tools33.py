#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline check: official archives in a local staging area, no installation."""
import argparse
import json
import lzma
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare33 import check, pin, sha, write

CORE = 'https://www.kernel.org/pub/tools/crosstool/files/bin/x86_64/7.5.0/'
DEB = 'https://deb.debian.org/debian/'
SUITE = DEB + 'dists/trixie/'
INDEX = 'main/binary-amd64/Packages.xz'
LOCK = {
    'InRelease': 'bfacad4ca61899ce20d4a0d439f29339f66541561b67506364efb88e27dee870',
    'Packages.xz': 'be3d7d96a040eda0505c1808cccc67f183bbc05dff0842c50f88e6c396557412',
    'sha256sums.asc': 'bef2635216f9d0235a19d920627a73b5b5013f8638f8a70806bb4b8e51da0aa4',
    'aarch64.tar.xz': '2399ecb4d622810e47096e931a7f21b6edb136844a4064f5c0983b5879b1bdf9',
    'arm.tar.xz': '022454f0ed116a17e5b6ee1b1cae18fc180c9b705386db957b36188915ce9597',
}
GNU = {'aarch64':'aarch64-linux', 'arm':'arm-linux-gnueabi'}
DEBS = set('clang-19 llvm-19 lld-19 libclang-cpp19 libclang-common-19-dev libpfm4 llvm-19-linker-tools libllvm19'.split())
TOOLS = 'clang ld.lld llvm-nm llvm-readelf llvm-objdump llvm-objcopy llvm-strip llvm-ar aarch64-linux-gcc arm-linux-gnueabi-gcc'.split()


def meta(file, url):
    return {'url': url, 'size': file.stat().st_size, 'sha256': sha(file)}


def signed_package_metadata(t):
    for name, digest in LOCK.items():
        pin(t/name, digest)
    result = {}
    for file, url in [('InRelease',SUITE+'InRelease'), ('Packages.xz',SUITE+INDEX),
                      ('sha256sums.asc',CORE+'sha256sums.asc')]:
        result[file] = meta(t/file, url)
    with tempfile.TemporaryDirectory() as temp:
        release = Path(temp)/'Release'
        sq = subprocess.run(['sqv','--keyring','/usr/share/keyrings/debian-archive-keyring.gpg',
                             '--cleartext','--output',release,t/'InRelease'],
                            check=True, text=True, capture_output=True)
        sig = sorted(set(re.findall(r'\b[A-F0-9]{40}\b', sq.stdout+'\n'+sq.stderr)))
        check(len(sig)>=1, 'no Debian signature')
        pin(release,'85db0e6a65df5e63f8fc362ea469eac0f123df5b639a7eefdd08435cac082e83')
        lines = [line.split() for line in release.read_text().splitlines()]
        check([LOCK['Packages.xz'], str((t/'Packages.xz').stat().st_size), INDEX] in lines,
              'signed index mismatch')
        check(['Codename:', 'trixie'] in lines and ['Version:', '13.8'] in lines, 'suite mismatch')
    seen = set()
    fields = {}
    with lzma.open(t/'Packages.xz','rt',encoding='utf-8') as stream:
        for line in stream:
            if line != '\n':
                if line[:1].isalpha() and ': ' in line:
                    k,v = line.strip().split(': ',1) if ': ' in line.strip() else ('','')
                    if k in ('Package','Version','Architecture','Size','SHA256','Filename'):
                        fields[k] = v
                continue
            name = fields.get('Package')
            if name in DEBS:
                file = t/(name+'.deb')
                check(name not in seen and fields['Architecture']=='amd64', 'duplicate or wrong arch')
                seen.add(name)
                pin(file, fields['SHA256'])
                check(file.stat().st_size==int(fields['Size']), 'deb size')
                check(fields['Filename'].startswith('pool/main/'), 'foreign package')
                result[file.name] = {**meta(file, DEB+fields['Filename']), 'version':fields['Version']}
            fields = {}
    check(seen == DEBS, 'incomplete Debian tools')
    sums=(t/'sha256sums.asc').read_text().splitlines()
    for arch, triple in GNU.items():
        name=arch+'.tar.xz'
        remote='x86_64-gcc-7.5.0-nolibc-'+triple+'.tar.xz'
        check(sums.count(LOCK[name]+'  '+remote)==1, 'kernel.org checksum mismatch')
        result[name] = meta(t/name,CORE+remote)
    return {'inputs':result, 'signed_debian_release':sig, 'kernel_org': 'HTTPS + pinned SHA256; no developer-signature claim'}


def installed(t):
    versions = {}
    for name in TOOLS:
        found = shutil.which(name)
        check(found, 'missing tool '+name)
        file=Path(found).resolve()
        check(t.resolve() in file.parents, 'not the isolated tool: '+name)
        expected='7.5.0' if name.endswith('-gcc') else '19.1.7'
        v = subprocess.check_output([file if name.endswith('-gcc') else found,
                                     '--version'], text=True, stderr=subprocess.STDOUT)
        check(expected in v, 'wrong version: '+name)
        versions[name]={'version':expected,'sha256':sha(file)}
    return versions


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('staging',type=Path)
    parser.add_argument('--archives-only',action='store_true')
    parser.add_argument('--output',type=Path)
    parser.add_argument('--compare',type=Path)
    opt=parser.parse_args()
    record=signed_package_metadata(opt.staging)
    if not opt.archives_only:
        record['isolated_executables']=installed(opt.staging)
    if opt.compare:
        expected=json.loads(opt.compare.read_text())
        if opt.archives_only:
            expected.pop('isolated_executables')
        check(record==expected,'toolchain differs from the sealed run')
    if opt.output:
        write(opt.output,json.dumps(record,sort_keys=True,indent=2)+'\n')
    print('PASS Debian 13.8 InRelease: %d signatures, 8 Debian packages, 2 kernel.org archive checksums, %d isolated tools'
          %(len(record['signed_debian_release']),len(record.get('isolated_executables',{}))))


if __name__=='__main__':
    main()
