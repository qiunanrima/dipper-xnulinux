# SPDX-License-Identifier: GPL-2.0-only
"""Offline provenance for the relative resource lifetime projection only."""
import json,hashlib,sys
from pathlib import Path
PIN='2c28f1d7196de2166f8aa9fcd53d66f101ca588a73ad87549c5cfcf96bf36b54'
REV='86cd8e53fa486995955ea5b564d11f0d4c0f7ff5'
REQUIRED={
  2598:'err = fki_random_wait();',2600:'if (ramdisk)',2601:'fki_blob_get(ramdisk,',
  2602:'goto fail;',2604:'if (trustcache)',2605:'fki_blob_get(trustcache,',
  2606:'goto fail;',2608:'fki_chan_open(CONSOLE_CHAN)',2609:'goto fail;',2610:'console_open = 1;',
  2632:'fki_blob_get(image,',2633:'goto fail;',2560:'if (blob) { fki_blob_put(blob); blob = 0; }',
  2561:'if (rd_blob) { fki_blob_put(rd_blob); rd_blob = 0; }',
  2562:'if (tc_blob) { fki_blob_put(tc_blob); tc_blob = 0; }',
  2569:'if (console_open) { fki_chan_close(CONSOLE_CHAN); console_open = 0; }',
  2659:'fail:',2660:'xnu_cleanup();',2666:'xnu_cleanup();'}
def ok(seq):
    return all(token in seq[n-1] for n,token in REQUIRED.items())
def inspect(source):
    raw=source.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=PIN:raise ValueError("wrong upstream source")
    seq=raw.decode().splitlines()
    if not ok(seq):raise ValueError("unmatched resource ordering")
    rejected=0
    for n in REQUIRED:
        bad=seq.copy();bad[n-1]=''
        if ok(bad):raise ValueError("missing evidence not rejected")
        rejected+=1
    print(json.dumps(dict(revision=REV,sha256=PIN,checked_lines=sorted(REQUIRED),deletions_rejected=rejected,
          projection=['A','B','channel','C','-C','-A','-B','-channel'],
          full_guest=False,full_teardown=False),indent=2))
if __name__=='__main__':inspect(Path(sys.argv[1]))
