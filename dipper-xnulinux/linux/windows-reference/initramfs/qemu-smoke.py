#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Boot one isolated QEMU guest and check the PID 1 marker on the serial console."""
import argparse
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time

READY = b"XNL49_INITRAMFS_READY pid=1"
FAIL = (b"XNL49_INITRAMFS_FAIL", b"Kernel panic", b"No working init found")
PROBE = b"xnl49: built-in host probe selftest PASS"


def check(args, log):
    cmd = [
        args.qemu, "-nodefaults", "-machine", "virt", "-cpu", "cortex-a57", "-m", "256",
        "-smp", "2", "-display", "none", "-monitor", "none", "-serial", "stdio",
        "-nic", "none", "-no-reboot", "-kernel", str(args.image.resolve()),
        "-initrd", str(args.initramfs.resolve()), "-append",
        "console=ttyAMA0 rdinit=/init panic=1",
    ]
    if args.firmware_dir:
        cmd[1:1] = ["-L", str(args.firmware_dir.resolve())]
    lines = queue.Queue()

    def read_output(stream):
        try:
            for line in iter(stream.readline, b""):
                lines.put(line)
        finally:
            lines.put(None)

    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as qemu:
        threading.Thread(target=read_output, args=(qemu.stdout,), daemon=True).start()
        deadline = time.monotonic() + args.timeout
        ok = False
        found_probe = False
        reason = "timeout before PID 1 marker"
        try:
            while time.monotonic() < deadline:
                try:
                    line = lines.get(timeout=max(0, deadline - time.monotonic()))
                except queue.Empty:
                    break
                if line is None:
                    reason = "QEMU exited before PID 1 marker"
                    break
                log.write(line)
                log.flush()
                if any(flag in line for flag in FAIL):
                    reason = line.decode(errors="replace").strip()
                    break
                found_probe |= PROBE in line
                if READY in line:
                    ok = found_probe or not args.require_probe
                    reason = "built-in host probe marker missing" if not ok else ""
                    break
        finally:
            if qemu.poll() is None:
                qemu.terminate()
                try:
                    qemu.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    qemu.kill()
                    qemu.wait()
    if not ok:
        print(f"FAIL: {reason} (see {args.log})", file=sys.stderr)
        return 1
    print(f"PASS: ARM64 Linux serial reached /init as PID 1 (log: {args.log})")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    parser.add_argument("--firmware-dir", type=Path, help="optional QEMU data directory")
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--initramfs", required=True, type=Path)
    parser.add_argument("--log", required=True, type=Path)
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--require-probe", action="store_true")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    for path in (args.image, args.initramfs):
        if not path.is_file():
            parser.error(f"missing input: {path}")
    args.log.parent.mkdir(parents=True, exist_ok=True)
    with args.log.open("xb") as log:
        return check(args, log)


if __name__ == "__main__":
    sys.exit(main())
