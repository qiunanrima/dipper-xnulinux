#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Direct, uninstrumented reader + decoder round-trip. Fixtures only."""
import itertools
from pathlib import Path
import os
import subprocess
import json
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parent))
from interpret34 import decode, STATUS, ENCODER, DPMS, cases


def ensure(good):
    if not good:
        raise ValueError('unexpected fixture result')


def run(cmd):
    n = 0
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
        d = Path(tmp)
        fd = os.open(d, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            ensure(fd >= 3)

            def call(rc, *args):
                nonlocal n
                r = subprocess.run(cmd+list(args),stdin=subprocess.DEVNULL,pass_fds=(fd,),
                                   capture_output=True,timeout=5)
                ensure(r.returncode==rc and not r.stderr)
                n += 1
                return r.stdout

            for row in itertools.product(STATUS, ENCODER, DPMS):
                for key,word in zip(('status','enabled','dpms'),row):
                    (d/key).write_text(word+'\n')
                line=call(0,str(fd))
                value=decode(line)
                ensure(value['drm_cached_state']==dict(result='two_matching_reads',
                      connector=row[0],encoder=row[1],dpms=row[2]))
                ensure(all(value[k]=='unverified' for k in
                           ('kernel_entered','actual_pixels','android_survived')))
            (d/'status').unlink()
            ensure(call(1,str(fd))==b'C34K cached=unavailable\n')
            (d/'other').write_bytes(b'connected\n')
            (d/'status').symlink_to('other')
            ensure(call(1,str(fd))==b'C34K cached=unavailable\n')
            (d/'status').unlink()
            (d/'status').write_bytes(b'not-a-real-sysfs-value\n')
            ensure(call(1,str(fd))==b'C34K cached=invalid\n')
            for args in ([], ['-1'], ['2'], ['0'], ['stdin'], ['03'], ['3x'],
                         ['2147483648'], ['999999999999999999'], ['3','4']):
                ensure(call(2,*args)==b'')
        finally:
            os.close(fd)
    return n


if __name__=='__main__':
    ensure(__debug__)
    summary={'native':run(['./cli-native']), 'arm64_user':run(['qemu-aarch64','./cli-arm64']),
             'marker':cases()}
    print(json.dumps(summary,sort_keys=True))
