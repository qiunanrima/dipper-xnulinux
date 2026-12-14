#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Decode exactly one cached-state marker, never a kernel log or device path."""
from itertools import product
import json
import sys

STATUS = ("connected", "disconnected", "unknown")
ENCODER = ("enabled", "disabled")
DPMS = ("On", "Standby", "Suspend", "Off")
ERRORS = ("unavailable", "changed", "invalid")


def decode(line):
    """Parse only the fixed vocabulary produced by c34k_observe()."""
    other = {'kernel_entered': 'unverified', 'actual_pixels': 'unverified',
             'android_survived': 'unverified'}
    for state in ERRORS:
        if line == ('C34K cached=' + state + '\n').encode('ascii'):
            return {**other, 'drm_cached_state': {'result': state}}
    for s, e, p in product(STATUS, ENCODER, DPMS):
        if line == f'C34K cached={s},{e},{p}\n'.encode('ascii'):
            return {**other, 'drm_cached_state': {'result': 'two_matching_reads',
                    'connector':s, 'encoder':e, 'dpms':p}}
    raise ValueError('not one exact C34K marker')


def cases():
    observed = set()
    for row in product(STATUS, ENCODER, DPMS):
        got = decode(('C34K cached=' + ','.join(row) + '\n').encode('ascii'))
        assert all(got[k] == 'unverified' for k in ('kernel_entered','actual_pixels','android_survived'))
        info = got['drm_cached_state']
        assert info['result'] == 'two_matching_reads'
        observed.add((info['connector'],info['encoder'],info['dpms']))
    assert observed == set(product(STATUS, ENCODER, DPMS))
    for status in ERRORS:
        assert decode(f'C34K cached={status}\n'.encode())['drm_cached_state'] == {'result': status}
    ok = b'C34K cached=connected,enabled,On\n'
    invalid = [b'', ok[:-1], ok+ok, b'junk'+ok, ok+b'junk', b'C34K cached=PASS\n',
               b'C34K cached=connected,enabled,on\n', b'C34K cached=connected\x00,enabled,On\n',
               b'C34K cached=connected,disabled,On\r\n', b'FKI49 direct-subset PASS\n',
               b'C34K cached=connected,enabled,On,pixels_ok\n', b'Z'*80]
    for line in invalid:
        try:
            decode(line)
        except ValueError:
            continue
        raise ValueError('malformed marker accepted')
    return {'tuples':len(observed),'states':len(ERRORS),'rejected':len(invalid)}


if __name__=='__main__':
    if sys.argv[1:]==['--test'] and __debug__:
        print(json.dumps(cases(),sort_keys=True))
    elif len(sys.argv)==1:
        try:
            print(json.dumps(decode(sys.stdin.buffer.read(65)),sort_keys=True))
        except ValueError:
            print('not one exact C34K marker',file=sys.stderr)
            sys.exit(1)
    else:
        sys.exit('usage: interpret34.py [--test] (expects one marker and EOF, not logs)')
