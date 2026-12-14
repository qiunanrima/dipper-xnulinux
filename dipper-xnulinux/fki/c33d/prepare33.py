#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Apply only the verified C29+C30S built-in diagnostic to a clean 4.9 dipper copy."""
from hashlib import sha256
from pathlib import Path, PurePosixPath
from zipfile import ZipFile
import difflib, json, shutil, subprocess, sys

ARCH = {
    'c29': ('Mi8-FKI49-C29-Linux-readiness-source', 12,
            '85dccb03624af7ce5f570aff33cb6087aba2fd99ac9fd7553e1e49ab735893fd'),
    'c30s': ('Mi8-FKI49-C30S-Linux-worker-cancel-source', 10,
             'b0021ad5ee91728b9a1fa2e3e334ad29d5a60435656500f4cea086b9ec856f2e'),
}
BASE = {
    'drivers/Kconfig': '59e00abf8c89d4a3c6c3898674da046285443aaf704d9537ef4700a6e55a5210',
    'drivers/Makefile': 'b1ce11a547066d39f15ba84f479c506e54458e9e4e00fc2ed545f3bb241da3f0',
    'arch/arm64/configs/vendor/xiaomi/mi845_defconfig': '98170919be5f20dc94f5ac6dfb8a61b631c23ed630644cd7f9519ba3a6a45c84',
    'arch/arm64/configs/vendor/xiaomi/dipper.config': 'e63fbd7525e06ca50a51099ed32e1c49b4e4618778e24ee2d77bfb210d975fa5',
}
KCONF = """
if ARCH_QCOM && MACH_XIAOMI_SDM845 && MACH_XIAOMI_E1N
source "drivers/dipper_fki49/Kconfig"
endif
"""
KMAKE = '\nobj-$(CONFIG_XNL49_DIPPER_FKI_DIAG) += dipper_fki49/\n'
CONFIG = "27b2a44c9a9309b89ec2bb7757dba44f860e50738ba12e245db4017b1668249a"
DIGEST = "4a616ccc5e17b86e8eebe2d1b45d8b1304cca37f41e7fcab08749ddfa04f3a51"
D = Path("drivers/dipper_fki49")


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(fn):
    check(fn.is_file() and not fn.is_symlink(), "not a plain file: "+fn.name)
    h = sha256()
    with fn.open('rb') as f:
        for data in iter(lambda: f.read(1048576), b''):
            h.update(data)
    return h.hexdigest()


def pin(f, h):
    check(sha(f) == h, 'wrong digest for '+f.name)


def write(fn, data):
    with fn.open('x') as stream:
        stream.write(data)


def unpack(zp, target, key):
    top, n, digest = ARCH[key]
    pin(zp, digest)
    target.mkdir()
    with ZipFile(zp) as z:
        check(len(z.infolist())==n and not z.testzip(), "bad Zip")
        for item in z.infolist():
            path = PurePosixPath(item.filename)
            check(len(path.parts)==2 and path.parts[0]==top and path.name not in ('', '.', '..')
                  and 0<item.file_size<1048576, "unexpected zip entry")
            data = z.read(item)
            check(data.decode('utf-8') and b'\0' not in data, 'requires text source')
            with (target/path.name).open('xb') as f:
                f.write(data)
    subprocess.run(['sha256sum', '--quiet', '-c', 'SHA256SUMS'], cwd=target, check=True)


def source(folder):
    names = {f.name:sha(f) for f in sorted(folder.iterdir())}
    check(len(names)==14 and sha256(''.join(f'{h}  {n}\n' for n,h in names.items()).encode()).hexdigest()
          ==DIGEST, 'host sources are not the audited single V1')
    return names


def apply(d, p):
    for args in (['--check'], []):
        subprocess.run(['git','apply','--no-index','--whitespace=error',*args,p],cwd=d,check=True)


def prepare(b, z29, z30, inp):
    k = b/'linux'
    p = b/'proof'
    check(not (k/'.git').exists() and not (k/D).exists() and not k.is_symlink(), 'new copy only')
    pin(p/'stock.config', CONFIG)
    for key,h in BASE.items():
        pin(k/key,h)
    unpack(z29,b/'c29','c29')
    unpack(z30,b/'c30s','c30s')
    meta=json.loads((b/'c29/evidence.json').read_text())
    check(len(meta['inputs'])==12, 'source count')
    for n,h in meta['inputs'].items():
        pin(inp/n,h)
    work = b/'stage'
    d = work/D
    d.mkdir(parents=True)
    for n in ['Kconfig','Makefile','supervisor.c','reference.h','drain.c','fki49_port.c','fki49_priv.h']:
        shutil.copyfile(inp/n,d/n)
    tmp = work/'upstream'
    tmp.mkdir()
    for a,y in (('fki_common.c','fki-ko_fki_common.c'), ('upstream_fki.h','fki-ko_fki.h'),
                ('linux64_abi.h','xnu-patches_include_linux64_abi.h'),
                ('linux_drivers_fki_fki.c','linux_drivers_fki_fki.c')):
        shutil.copyfile(inp/a,tmp/y)
    subprocess.run([sys.executable,'-IB',inp/'extract.py',tmp,d],check=True)
    patch29 = b/'c29/readiness49.patch'
    patch30 = b/'c30s/signal49.patch'
    pin(patch29,meta['patch'])
    pin(patch30,'f98fba347813cad15821bc08bcc23bd9e35ede7e8769f00e28811636b7802a09')
    apply(work, patch29)
    check({f.name:sha(f) for f in d.iterdir()}==meta['generated'],'C29 postimage')
    apply(work, patch30)
    hashes = source(d)
    patch = []
    for file, suffix in [('drivers/Kconfig',KCONF),('drivers/Makefile',KMAKE)]:
        before = (k/file).read_text()
        check("dipper_fki49" not in before, 'duplicate integration')
        patch += list(difflib.unified_diff(before.splitlines(True),(before+suffix).splitlines(True),
                                           'a/'+file,'b/'+file))
    write(p/'board33.patch',''.join(patch))
    shutil.copytree(d,k/D)
    apply(k,p/'board33.patch')
    check(source(k/D)==hashes,'drop-in byte drift')
    write(p/'sources.json',json.dumps({'generated':hashes,'vendor':BASE,
            'applied':{i:sha(k/i) for i in ['drivers/Kconfig','drivers/Makefile']},
            'patch':sha(p/'board33.patch'),'C29':sha(patch29),'C30S':sha(patch30)},
            sort_keys=True,indent=2)+'\n')
    print('PASS 12 pinned inputs, C29 then C30S: 14 files match clean V1, no VM additions')

if __name__=='__main__':
    prepare(*(Path(s).absolute() for s in sys.argv[1:]))
