#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Optional check of upstream event flow, byte identity and the private subset."""
import hashlib, json, sys
from pathlib import Path
from extract47 import pin, verify, C4, ABI, XNU, REV
HERE=Path(__file__).resolve().parent

def need(value,label):
    if not value:
        raise ValueError(label)
def review(chan,ref,tree):
    verify(chan,ref)
    lines=pin(chan,C4)
    need(''.join(lines[76:90]+lines[103:138])==(HERE/'g47-io.inc').read_text(),'C4 operations')
    atlas=json.loads(''.join(pin(ref/'tree.json','5db7b3590bf8ac0531647294653a9fbd300e8957dc25d8e4e8d54629fa0883be')))
    need(atlas['sha']==REV and not atlas.get('truncated',False),'upstream tree')
    blobs={item['path']:item['sha'] for item in atlas['tree'] if item['type']=='blob'}
    def check(path,src,digest,pairs):
        lines=pin(ref/path,digest)
        b=''.join(lines).encode()
        need(hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==blobs[src],src)
        for n,s in pairs:
            need(s in lines[n-1],src+':'+str(n))
    check('upstream_fki.h','fki-ko/fki.h', ABI, [
        (145,'fki_kick_cpu()'), (238,'any CPU'), (262,'FKI_EVENT_CHAN(n)'),
        (263,'wrote to an empty ring'), (264,'fki_idle_until()'), (265,'clears them'),
        (270,'#define FKI_EVENT_CHAN(n)'), (271,'unsigned int fki_events(void);')])
    check('fki_common.c','fki-ko/fki_common.c','82cce475f312f5fc85aae11a5853e1ed8202e53efc4e299c44e36a68de2c6ef9',[
        (221,'WRITE_ONCE(fki_idle_task'), (222,'smp_mb()'), (223,'atomic_read(&fki_event_bits)'),
        (224,'schedule_hrtimeout_range'), (281,'smp_mb()'), (284,'wake_up_process(t)'),
        (287,'smp_call_function_single_async'), (302,'atomic_or(events, &fki_event_bits)'),
        (304,'fki_kick_cpu(0)'), (310,'atomic_xchg(&fki_event_bits, 0)')])
    abi='7b8cd746a04cbaf5c034308781857e43548bc564669903c7736e6cfc9ec605a1'
    check('linux64_abi.h','xnu-patches/include/linux64_abi.h',abi,[
        (65,'= 993'), (190,"Channel 0 is the host's own"), (191,'-EBUSY'),
        (223,'linux64_ipi_pending'), (229,'#define LINUX64_EVENT_CHAN(n)')])
    check('xnu_main.c','xnu-ko/xnu_main.c',XNU,[
        (640,'linux_cpu_of_slot[slot] != 0'), (642,'ev = fki_events() & xnu_chans;'),
        (643,'!ev || !xnu_host_events'), (646,'__atomic_fetch_or'), (647,'__atomic_store_n'),
        (659,'fki_chan_read(CONSOLE_CHAN'), (661,'FKI_CHAN_HUP'), (662,'fki_chan_reopen(CONSOLE_CHAN)'),
        (679,'xnu_chans |= bit;'), (682,'xnu_chans &= ~bit;'), (765,'host_events_post(in_s);'),
        (1007,'console_open ? console_input(')])
    base=tree/'linux/drivers/dipper_fki49'
    src=pin(base/'supervisor.c','1fe094ed063acb3ac0784741382ec69d55c190881f23df4a4ece18fdd7587adc')
    need(sum('WRITE_ONCE(owner,current)' in line for line in src)==1,'owner line')
    pin(base/'upstream_fki.h',ABI)
    pin(base/'linux64_abi.h',abi)
    for file in ('e48-core.h','event48.h'):
        text=(HERE/file).read_text()
        for s in ['WRITE_ONCE(owner,','WRITE_ONCE(go,','EXPORT_SYMBOL','kthread_bind(current',
                  'set_cpus_allowed','fki49_is_owner_worker(', 'fki49_hostcall_v8(',
                  'fki_enter(', 'fki_kick_cpu(', 'fki_events(', 'fki_idle_until(']:
            need(s not in text,file+': unexpected authority call')
    print('Pinned C4/C30S and upstream channel-zero ownership, raw wake, take and filter match',REV)
if __name__=='__main__':
    review(*map(Path,sys.argv[1:]))
