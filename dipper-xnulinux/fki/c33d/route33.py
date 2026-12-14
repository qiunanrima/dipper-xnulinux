#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe unchanged USB and restart prerequisites. No Android userspace or real reboot."""
from collections import Counter
from pathlib import Path
import json
import re
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare33 import check, pin, write, sha
from object33 import run, sections, sec_hash

# The source path -> source hash -> expected linked symbol set is fixed to the vendor baseline.
ROUTES = {
 'drivers/usb/gadget/function/f_fs': ('e5717a87e6e0be0e7fd5d609c7afa007d8028507c1df88e4beea4e3a14fc0d00',
   ['ffs_func_bind','ffs_fs_type'],['register_filesystem(&ffs_fs_type)','func->function.bind = ffs_func_bind;']),
 'drivers/usb/gadget/configfs': ('013f63d2477bd11f6bc81ea38382c8ade61256b7b9fe2c55e5da146f0d681f12',
   ['configfs_composite_bind'], ['.bind = configfs_composite_bind,','usb_gadget_probe_driver(&gi->composite.gadget_driver)']),
 'drivers/usb/dwc3/dwc3-msm': ('0ad5033459a93c44902e4a0ec2a6c870d49b4ddccf8bce9439b40cb6cadc5ed0',
   ['dwc3_msm_probe'],['.compatible = "qcom,dwc-usb3-msm",','.probe = dwc3_msm_probe,']),
 'drivers/usb/dwc3/gadget': ('41e38bd4fe0b0d905477f59879c890d6ce8193d8498204374c7d935ce72923b9',
   ['dwc3_gadget_init'],['int dwc3_gadget_init(struct dwc3 *dwc)']),
 'drivers/usb/gadget/udc/core': ('3410af06b7de19757dfea294959f4f8e5391ea6aacb4df910fc4aadb80fcf1d9',
   ['usb_gadget_probe_driver'],['int usb_gadget_probe_driver(struct usb_gadget_driver *driver)']),
 'drivers/power/reset/msm-poweroff': ('4508ce948413df70d2b06ab28aa1ee45926c635f092111de210884f3d119127f',
   ['do_msm_restart','msm_restart_probe'],['.compatible = "qcom,pshold"', '.probe = msm_restart_probe,',
   'arm_pm_restart = do_msm_restart;']),
 'kernel/reboot': ('26a5412f18d29581785a6b05895c8e3bb64968fe2c5f385930aeef1d410ba208',
   ['kernel_restart'], ['machine_restart(cmd);']),
 'arch/arm64/kernel/process': ('b14749027a0d105bfdf0c8ae4d519106c81fe04ddd942eb8667e6e3b38c12d77',
   ['machine_restart','arm_pm_restart'],['if (arm_pm_restart) arm_pm_restart(reboot_mode, cmd);'])
}
TARGETS = {
 'drivers/usb/gadget/function/f_fs':'register_filesystem',
 'drivers/usb/gadget/configfs':'usb_gadget_probe_driver',
 'drivers/power/reset/msm-poweroff':'arm_pm_restart',
 'kernel/reboot':'machine_restart',
 'arch/arm64/kernel/process':'arm_pm_restart',
}
BOUND = set(name for _,symbols,_ in ROUTES.values() for name in symbols)


def routes(k,o):
    result={}
    for stem,(digest,symbols,phrases) in ROUTES.items():
        path=k/(stem+'.c')
        pin(path,digest)
        text=' '.join(path.read_text().split())
        check(all(item in text for item in phrases), 'source contract '+stem)
        obj=o/(stem+'.o')
        data,sec=sections(obj)
        names=Counter(i.split()[-1] for i in run('llvm-nm','--defined-only',obj).splitlines() if i.strip())
        check(all(names[i]==1 for i in symbols),'symbol binding '+stem)
        refs={}
        if stem in TARGETS:
            name=TARGETS[stem]
            rows=(i.split() for i in run('llvm-readelf','-rW',obj).splitlines())
            refs=dict(sorted(Counter(i[2] for i in rows if len(i)>=5 and i[4]==name and i[2] in
                ('R_AARCH64_CALL26','R_AARCH64_JUMP26','R_AARCH64_ADR_PREL_PG_HI21',
                 'R_AARCH64_LDST64_ABS_LO12_NC')).items()))
            check(refs and (name=='arm_pm_restart' or 'R_AARCH64_CALL26' in refs or
                             'R_AARCH64_JUMP26' in refs),'no direct reference '+stem+' to '+name)
        result[stem]={'source':digest,'object':sha(obj),'text':sec_hash(data,sec['.text']),
            'symbols':symbols,'reference':TARGETS.get(stem),'relocations':refs}
    return result


if __name__=='__main__':
    k,o,target=map(Path,sys.argv[1:])
    record=routes(k,o)
    write(target,json.dumps(record,sort_keys=True,indent=2)+'\n')
    print('PASS %d vendor sources and objects, %d symbols; static USB/reset prerequisites only'%
          (len(record),len(BOUND)))
