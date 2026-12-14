#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pin the existing synthetic fixture, import only a value type and pure RAM rules."""
from pathlib import Path
import sys, hashlib
HERE = Path(__file__).resolve().parent
REV = '86cd8e53fa486995955ea5b564d11f0d4c0f7ff5'
XNU = '2c28f1d7196de2166f8aa9fcd53d66f101ca588a73ad87549c5cfcf96bf36b54'
ABI = 'c9e59195d2857901676de96f8056a25cc26f3ac1265afe425e08535e794875fc'
C4  = 'cd4d40e4cf202b1e42060a39f108ca32048962791797bc30f5001270b7670794'

def pin(p, digest):
    data = Path(p).read_bytes()
    if hashlib.sha256(data).hexdigest()!=digest: raise ValueError('unexpected input '+Path(p).name)
    return data.decode().splitlines(keepends=True)

def extract(chan):
    lines=pin(chan,C4)
    # Deliberately exclude the real C4 service, all owner/session state,
    # entry points, peer task, event machinery, and all shared queues.
    return ('/* SPDX-License-Identifier: GPL-2.0-only */\n'
            '/* Private value subset from pinned chan49.c:26-36,91-102,139,153-162. */\n'
            + ''.join(lines[25:36]) + '};\n' + ''.join(lines[90:102]+lines[138:139]) +
            'static int c47_value(struct c4_channel *c, enum c4_action op)\n'
            '{\n\tint rc = 0;\n' + ''.join(lines[152:162]).replace('else if (op == C4_OPEN)', 'if (op == C4_OPEN)') +
            '\treturn rc;\n}\n')

def verify(chan,ref):
    x=pin(ref/'xnu_main.c',XNU)
    h=pin(ref/'upstream_fki.h',ABI)
    for n,need in [(169,'#define CONSOLE_CHAN 0'),(2569,'if (console_open) { fki_chan_close(CONSOLE_CHAN); console_open = 0; }'),
                   (2579,'if (fki_version() != FKI_VERSION)'),(2580,'return -22;'),(2598,'err = fki_random_wait();'),
                   (2608,'err = fki_chan_open(CONSOLE_CHAN);'),(2609,'goto fail;'),(2610,'console_open = 1;'),
                   (2632,'fki_blob_get(image,'),(2660,'xnu_cleanup();')]:
        if need not in x[n-1]: raise ValueError('upstream anchor '+str(n))
    for n,need in [(240,'#define FKI_CHANNELS 2'),(244,'int fki_chan_open(unsigned int chan);'),
                   (245,'void fki_chan_close(unsigned int chan);'),(252,'int fki_chan_reopen(unsigned int chan);')]:
        if need not in h[n-1]: raise ValueError('interface anchor '+str(n))
    if (HERE/'c47-value.inc').read_bytes()!=extract(chan).encode(): raise ValueError('value rules drift')

if __name__=='__main__':
    verify(Path(sys.argv[1]),Path(sys.argv[2]))
    print('Pinned C4 value subset and upstream ordering match',REV)
