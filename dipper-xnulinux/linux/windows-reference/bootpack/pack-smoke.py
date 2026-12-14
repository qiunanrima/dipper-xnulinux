"""Offline Dipper boot container packer. Does not contact a device."""
import argparse
import gzip
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
VENDOR = ROOT / "aosp-android-15.0.0_r36"
HASHES = {
    "mkbootimg.py": "37d84b3d162e0bc62e36c1f4e1c63c85ea0caa9f29be023eb2f8efe006ad948c",
    "unpack_bootimg.py": "a9d260978a63bd06a24b6347e7dee8a28ff96639793caea15dff6aa491316308",
    "gki/generate_gki_certificate.py": "6ee0b2e3c3323ae8fccf326bf9a526451eac977005efabf7d129b3063bcfb945",
}
# Legacy header v1 and page size follow LineageOS SDM845 BoardConfigCommon.
CMDLINE = "console=ttyMSM0,115200n8 earlycon=msm_geni_serial,0xA84000 androidboot.hardware=qcom ehci-hcd.park=3 lpm_levels.sleep_disabled=1 service_locator.enable=1 swiotlb=2048 androidboot.usbcontroller=a600000.dwc3 rdinit=/init ro"
LIMIT = 67092480

def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--ramdisk", type=Path, required=True)
    p.add_argument("--kernel-sha256", required=True)
    p.add_argument("--ramdisk-sha256", required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    for file, digest in HASHES.items():
        if sha(VENDOR / file) != digest:
            p.error("pinned AOSP tool changed: " + file)
    for path, expected in ((a.kernel, a.kernel_sha256), (a.ramdisk, a.ramdisk_sha256)):
        if sha(path) != expected.lower():
            p.error("input SHA256 mismatch: " + path.name)
    if a.kernel.open("rb").read(2) != b"\x1f\x8b":
        p.error("expected compressed Image.gz-dtb")
    with gzip.open(a.ramdisk, "rb") as f:
        if f.read(6) != b"070701":
            p.error("expected gzip-compressed newc ramdisk")
    if a.output.exists():
        p.error("will not overwrite existing output")
    if not a.output.parent.is_dir():
        p.error("output directory must already exist")
    with tempfile.TemporaryDirectory(prefix="dipper-bootpack-", dir=a.output.parent) as tmp:
        d = Path(tmp)
        staged = d / "boot.img"
        subprocess.run([sys.executable, "-B", str(VENDOR / "mkbootimg.py"),
                        "--header_version", "1", "--base", "0x00000000",
                        "--pagesize", "4096", "--kernel", str(a.kernel),
                        "--ramdisk", str(a.ramdisk), "--cmdline", CMDLINE,
                        "-o", str(staged)], check=True)
        if staged.stat().st_size > LIMIT:
            p.error("packed image exceeds Dipper boot image size in BoardConfig")
        unpacked = d / "unpacked"
        subprocess.run([sys.executable, "-B", str(VENDOR / "unpack_bootimg.py"),
                        "--boot_img", str(staged), "--out", str(unpacked)], check=True)
        if sha(unpacked / "kernel") != a.kernel_sha256.lower() or sha(unpacked / "ramdisk") != a.ramdisk_sha256.lower():
            p.error("round-trip extraction mismatch")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        with os.fdopen(os.open(a.output, flags, 0o644), "wb") as f:
            f.write(staged.read_bytes())
    print(f"Verified offline boot container: {a.output.name}, {a.output.stat().st_size} bytes, SHA256={sha(a.output)}")
    print("No device operation. A container check is not a boot or safety test.")

if __name__ == "__main__":
    main()
