# SPDX-License-Identifier: MIT
"""No handset access. Exercise passive-extra.sh with private, synthetic directories."""
import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = (ROOT / "passive-extra.sh").read_text(encoding="ascii")
FS = 'kind=$(/bin/busybox stat -f -c %t "$base" 2>/dev/null) || unknown'
BUS = "sys/bus/msm_subsys/devices/subsys3"
PHYS = "sys/devices/platform/soc/4080000.qcom,mss/subsys3"
DB = "sys/kernel/debug/icnss/stats"
EMPTY = "modem=unknown crash_count=unknown"
OK = "modem=ONLINE crash_count=3"
UNKNOWN = "stats=unknown"
VIS = "stats=visible arrive=4:3 exit=0:0 ready=1:1 qmi=yes fw=yes probed=yes"
STATS = ("      cap_build: PrivateCanary\n"
         "              SERVER_ARRIVE            4                     3\n"
         "                SERVER_EXIT            0                     0\n"
         "                   FW_READY            1                     1\n"
         "State: 0xf(QMI CONN | POWER ON | FW READY | DRIVER PROBED)")


def ssr(base=BUS, name="modem", state="ONLINE", count="3"):
    return {base+"/name": name, base+"/state": state, base+"/crash_count": count}


def cases():
    yes = "64626720"
    yield "hidden", {}, yes, EMPTY, UNKNOWN
    yield "visible", ssr(), yes, OK, UNKNOWN
    yield "other", ssr(name="adsp"), yes, EMPTY, UNKNOWN
    yield "alt", ssr(PHYS), yes, OK, UNKNOWN
    yield "same", {**ssr(), **ssr(PHYS)}, yes, OK, UNKNOWN
    yield "conflict", {**ssr(), **ssr(PHYS, count="4")}, yes, "modem=unstable crash_count=unknown", UNKNOWN
    yield "no-count", {k:v for k,v in ssr().items() if not k.endswith("/crash_count")}, yes, EMPTY, UNKNOWN
    yield "mask", ssr(state="na"), yes, EMPTY, UNKNOWN
    yield "zero", ssr(state="OFFLINING",count="0"), yes, "modem=OFFLINING crash_count=0", UNKNOWN
    yield "offline", ssr(state="OFFLINE"), yes, "modem=OFFLINE crash_count=3", UNKNOWN
    for bad in ("-1","03","2147483648","private","9 2","0xff","", "1234567890123"):
        yield "bad", ssr(count=bad), yes, EMPTY, UNKNOWN
    yield "full", {**ssr(), DB:STATS}, yes, OK, VIS
    yield "nomount", {DB:STATS}, "62656572", EMPTY, UNKNOWN
    yield "zero", {DB:STATS.replace("0xf(QMI CONN | POWER ON | FW READY | DRIVER PROBED)", "0x0()")}, yes, EMPTY, VIS.replace("yes","no")
    yield "dup", {DB:STATS+"\nFW_READY 3 3"}, yes, EMPTY, UNKNOWN
    yield "bad-state", {DB:STATS.replace("0xf","0xg")}, yes, EMPTY, UNKNOWN
    yield "masked", {DB:STATS.replace("FW_READY","FW_READY_OTHER")}, yes, EMPTY, UNKNOWN
    yield "malformed", {DB:STATS.replace("SERVER_EXIT","SERVER_EXIT canary")}, yes, EMPTY, UNKNOWN
    yield "bad-counter", {DB:STATS.replace("FW_READY            1","FW_READY 4294967296")}, yes, EMPTY, UNKNOWN


def material():
    assert SOURCE.count("S=/sys\n") == 1 and SOURCE.count(FS) == 1
    for index,(name,files,fs,state,stats) in enumerate(cases()):
        root = f"trial{index}"
        script = SOURCE.replace("S=/sys\n",f"S=./{root}/sys\n").replace(FS,f"kind={fs}")
        assert "/sys/" not in script and "/bin/busybox" not in script
        result = "dipper.ssr.v1 "+state+"\ndipper.icnss.v1 "+stats
        entries = {root: None}
        for path, text in files.items():
            p = Path(root)/path
            for d in reversed(p.parents):
                if str(d) != ".":
                    entries[d.as_posix()] = None
            entries[p.as_posix()] = (text+"\n").encode("ascii")
        yield name, entries, script, (2 if stats == UNKNOWN else 0), result


def run():
    for n, (name,entries,script,code,text) in enumerate(material(), 1):
        with tempfile.TemporaryDirectory() as tmp:
            for path, data in entries.items():
                p = Path(tmp)/path
                if data is None: p.mkdir(exist_ok=True)
                else: p.write_bytes(data)
            r = subprocess.run([shutil.which("sh"),"-s"], input=script, text=True, cwd=tmp,
                               check=False, capture_output=True, timeout=4)
            assert (r.stdout.rstrip(),r.returncode,r.stderr)==(text,code,""), name
            for path, data in entries.items():
                if data is not None: assert (Path(tmp)/path).read_bytes() == data
    print(f"PASS {n} synthetic extras snapshots")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for opt in ("--image", "--busybox-deb", "--qemu-root"):
        parser.add_argument(opt,type=Path)
    args = parser.parse_args()
    run()
    if any(vars(args).values()):
        if not all(vars(args).values()): parser.error("all guest paths required")
        sys.path.insert(0,str(ROOT.parent / "dipper-mpss-preflight"))
        import test_preflight as test
        test.material = material
        test.guest(args)
