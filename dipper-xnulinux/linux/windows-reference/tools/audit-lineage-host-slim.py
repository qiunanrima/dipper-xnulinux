#!/usr/bin/env python3
"""Fail closed if these two pinned Kconfig variants change unexpected symbols."""
import json
import re
import sys
from pathlib import Path

SLIM_USER = """
MEDIA_DIGITAL_TV_SUPPORT USB_CONFIGFS_MASS_STORAGE USB_CONFIGFS_F_MTP
USB_CONFIGFS_F_PTP USB_CONFIGFS_F_ACC USB_CONFIGFS_F_AUDIO_SRC
USB_CONFIGFS_F_MIDI USB_CONFIGFS_F_HID
""".split()
SLIM_CASCADE = """
DVB_CORE DVB_MAX_ADAPTERS DVB_NET MEDIA_ATTACH MEDIA_TUNER MEDIA_TUNER_MC44S803
MEDIA_TUNER_MT20XX MEDIA_TUNER_SIMPLE MEDIA_TUNER_TDA18271 MEDIA_TUNER_TDA827X
MEDIA_TUNER_TDA8290 MEDIA_TUNER_TDA9887 MEDIA_TUNER_XC2028 MEDIA_TUNER_XC4000
MEDIA_TUNER_XC5000 USB_F_ACC USB_F_AUDIO_SRC USB_F_HID USB_F_MASS_STORAGE
USB_F_MIDI USB_F_MTP USB_F_PTP
""".split()
ANDROID_USER = """
ANDROID_BINDER_IPC ASHMEM SDCARD_FS UID_SYS_STATS CPU_FREQ_TIMES PROC_UID
PPPOLAC PPPOPNS
""".split()
ANDROID_CASCADE = ["ANDROID_BINDER_DEVICES"]
REQUIRED_Y = """
ARCH_QCOM ARCH_SDM845 MACH_XIAOMI_E1N XNL49_HOST_PROBE OF OF_FLATTREE
BLK_DEV_INITRD RD_GZIP SYSFS CONFIGFS_FS PROC_FS UNIX98_PTYS TTY TMPFS PRINTK
USB_DWC3 USB_DWC3_DUAL_ROLE USB_DWC3_MSM USB_PHY USB_GADGET USB_LIBCOMPOSITE
USB_CONFIGFS USB_CONFIGFS_F_FS USB_F_FS USB_CONFIGFS_NCM USB_CONFIGFS_UEVENT
INET IPV6 TUN NET_NS PPP L2TP PPTP PPPOL2TP
SECCOMP SECCOMP_FILTER SECURITY SECURITY_SELINUX DEBUG_RODATA
DEBUG_SET_MODULE_RONX ANDROID_PARANOID_NETWORK
QCOM_LAZY_MAPPING ION ION_MSM ANDROID DM_VERITY DM_CRYPT MMC SCSI_UFSHCD
SCSI_UFS_QCOM PHY_QCOM_UFS THERMAL POWER_SUPPLY REGULATOR
ARM_ARCH_TIMER SUSPEND IOMMU_API ARM_SMMU FW_LOADER MSM_SUBSYSTEM_RESTART CMA
""".split()


def read_config(path):
    return {match[1]: match[2] for line in Path(path).read_text().splitlines()
            if (match := re.fullmatch(r"CONFIG_(\w+)=(.*)", line))}


def audit(mode, baseline, candidate):
    before, after = map(read_config, (baseline, candidate))
    explicit = SLIM_USER + (ANDROID_USER if mode == "no-android-v1" else [])
    cascaded = SLIM_CASCADE + (ANDROID_CASCADE if mode == "no-android-v1" else [])
    for key in REQUIRED_Y:
        if before.get(key) != "y" or after.get(key) != "y":
            raise SystemExit("required built-in CONFIG_" + key + " is no longer y")
    changed = {key: [before.get(key, "n"), after.get(key, "n")]
               for key in sorted(before.keys() | after.keys())
               if before.get(key, "n") != after.get(key, "n")}
    expected = set(explicit + cascaded)
    actual = set(changed)
    if expected != actual or any(out != "n" for _, out in changed.values()):
        raise SystemExit(f"unexpected config delta; extra={actual-expected}, missing={expected-actual}")
    print(json.dumps({"variant": mode, "explicit": sorted(explicit),
                      "transitive": sorted(cascaded), "resolved_delta": changed,
                      "retained_builtins": sorted(REQUIRED_Y)}, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] not in ("slim-v1", "no-android-v1"):
        raise SystemExit("usage: audit-lineage-host-slim.py VARIANT PROBE_ONLY_CONFIG CANDIDATE_CONFIG")
    audit(*sys.argv[1:])
