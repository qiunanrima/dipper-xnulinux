#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual compiled symbol map, refusal boundary and real double-link negative."""
import hashlib, json, re, shutil, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from seal31 import check, sha, pin
from assemble31 import contents, dump, match, unique, D, HELPERS, CONFLICTS

DIAG = "CONFIG_XNL49_DIPPER_FKI_DIAG"
JOIN = "CONFIG_XNL49_VM31_JOIN"
SCOPED = "CONFIG_XNL49_VM31_SCOPED"
CONFIG = {
    "v1":[DIAG], "default":[DIAG], "scoped":[DIAG, JOIN, SCOPED],
    "unscoped":[DIAG, JOIN], "disabled":[],
}
MODE_DELTA = "xnl49_console23_emit"
ADD = sorted(("xnl49_wait_private xnl49_post_private t20_arm t20_cancel t20_close "
              "t20_finish t20_issue t20_open t20_take t21_begin t21_end t21_observe").split())
READY = sorted(("r49_begin r49_note r49_unavailable r49_observe_linked r49_inspect "
                "r49_end r49_builtin_check").split())
WAIT = sorted(["prepare_to_wait", "finish_wait", "schedule_hrtimeout_range", "kthread_stop"])
SLOTS = ["fki49_drain_console", "fki49_hostcall_v8"]
ENTRY = ["fki_enter", "fki_leave", "xnl49_guest_entry"]
BASE = "9dd7718e896a3b4ab04b5ab4839f34fbe1af0c5edd086b15f1586e69fa97e072"
ACTUAL = "obj-$(CONFIG_XNL49_DIPPER_FKI_DIAG) += dipper_fki49/ dipper_ready_vm/"
REPLACE = """ifeq ($(CONFIG_XNL49_VM31_JOIN),y)
obj-y += dipper_vm31/ dipper_ready_vm/
else
""" + ACTUAL + """
endif"""
REF = "drivers/dipper_fki49"
TEST = "drivers/dipper_vm31"
VM = "drivers/dipper_ready_vm"
SOURCE = 'source "drivers/dipper_vm31/Kconfig"'


def nm(path, undef=False):
    flags = ["-u"] if undef else ["-g", "--defined-only"]
    out = subprocess.check_output(["aarch64-linux-gnu-nm", "--format=posix", *flags, path],text=True)
    return sorted(line.split()[0] for line in out.splitlines() if line.strip())


def vetted(folder, ref):
    check(not folder.is_symlink() and contents(folder) == ref and
          all(f.is_file() and not f.is_symlink() for f in folder.iterdir()), "source drift: " + folder.name)


def in_scope(n):
    return n.startswith(("fki_", "fki49_", "xnl49_", "r49_", "t20_", "t21_", "c31_"))


def export_check(path):
    records = subprocess.check_output(["aarch64-linux-gnu-nm", "--format=posix", path],text=True)
    check(not any(line.startswith(("__ksymtab_fki", "__ksymtab_xnl49", "__ksymtab_t20_",
                                  "__ksymtab_t21_", "__ksymtab_r49_", "__ksymtab_c31_"))
                  for line in records.splitlines()),"unexpected export")


def inventory(root, mode, stage):
    vm = root/"run"; o = vm/"out"; k = vm/"linux"
    p = root/"proof31"
    known = json.loads((root/"sealed/c29/evidence.json").read_text())
    inv = known["inventory"]
    headers = set(inv["linux_wired"] + inv["refusal_queries"] + inv["unsupported_stubs"] + inv["unlinked"])
    check(len(headers)==84, "upstream header size")
    decls = re.findall(r"\b(fki_[a-z0-9_]+)\s*\(", re.sub(r"/\*.*?\*/","",
                      (k/REF/"upstream_fki.h").read_text(),flags=re.S))
    check(len(decls) == 84 and set(decls) == headers, "header names")
    x = sorted(inv["linux_wired"] + inv["refusal_queries"] + inv["unsupported_stubs"])
    joined = JOIN in CONFIG[mode]
    active = DIAG in CONFIG[mode]
    feature = SCOPED in CONFIG[mode]
    expect = sorted((x+SLOTS+READY if active else []) + (ADD if joined else []) +
                    ([MODE_DELTA] if feature else []))
    # The only allowed configuration changes are in this isolated overlay.
    pin(vm/"baseline.config", BASE)
    lines = (o/".config").read_text().splitlines(True)
    visible = [s.strip() for s in lines if "_XNL49_" in s]
    check(sorted(s.split("=")[0] for s in visible if s.endswith("=y")) == sorted(CONFIG[mode]),
          "wrong selected mode " + mode + " " + str(visible))
    check(all(s in [key+"=y", "# "+key+" is not set"] for s in visible
              for key in [next((name for name in (DIAG,JOIN,SCOPED) if name in s), "no-match")]),
          "unexpected Kconfig entry")
    check("".join(s for s in lines if "_XNL49_" not in s) == (vm/"baseline.config").read_text(),
          "other Linux config changes detected")
    check(all(s+"\n" in lines for s in ["CONFIG_ARM64_4K_PAGES=y","CONFIG_ARM64_VA_BITS_39=y",
              "CONFIG_DEBUG_PREEMPT=y","CONFIG_SMP=y","CONFIG_FW_LOADER=y",
              "# CONFIG_ARCH_QCOM is not set"]),"wrong VM configuration")
    if mode == "v1":
        pin(o/".config",known["artifacts"]["out/.config"])
        check(sha(o/"arch/arm64/boot/Image") == sha(vm/"linux29-Image"),"V1 reference replaced")
    full = nm(o/"vmlinux")
    actual = [n for n in full if in_scope(n)]
    check(actual == expect, f"kernel name inventory {mode}: {actual}")
    check(not (set(ENTRY+HELPERS) & set(full)), "unexpected provider")
    check(not nm(o/"vmlinux",True), "vmlinux unresolved symbols")
    export_check(o/"vmlinux")
    target = p/mode
    target.mkdir()
    shutil.copyfile(o/"arch/arm64/boot/Image",target/"Image")
    files = {"Image":sha(target/"Image"), "vmlinux":sha(o/"vmlinux"), "config":sha(o/".config")}
    entry = dict(selected=visible, global_definitions=actual,
                 unavailable=sorted(headers - set(actual)), artifacts=files, mode=mode)
    if active:
        d = o/(TEST if joined else REF)
        obj = d/("vm31_builtin.o" if joined else "fki49_builtin.o")
        typed = sorted(n for n in nm(d/"readiness49.o",True) if n in headers or n in SLOTS)
        refs = nm(obj,True)
        port = nm(d/"fki49_port.o")
        check([name for name in nm(obj) if in_scope(name)] == expect, "composite provider drift")
        check([name for name in port if name in headers] == x, "wrong V1 port")
        check(typed == inv["typed_anchor_refs"], "typed references")
        check(not any(in_scope(n) for n in refs), "missing internal binding")
        if joined:
            check(set(WAIT) <= set(refs), "C5 waiting functions not linked")
            vetted(k/TEST, stage["joined"])
        for name in ("readiness49.o","fki49_port.o","supervisor.o","drain.o"):
            files[name] = sha(d/name)
        files["composite"] = sha(obj)
        files["selftest29.o"] = sha(o/VM/"selftest29.o")
        entry.update(public_provider=[n for n in port if n in headers], typed_refs=typed,
                     wait_refs=sorted(set(refs) & set(WAIT)))
    if mode == "default":
        original = json.loads((p/"v1/symbols.json").read_text())["artifacts"]
        for name in ("composite","fki49_port.o","supervisor.o","readiness49.o","drain.o","selftest29.o"):
            check(files[name] == original[name], "disabled changed V1: "+name)
    dump(target/"symbols.json",entry)
    print("PASS",mode,"Linux global definitions",len(actual),"present API",84-len(entry["unavailable"]),
          "Image",files["Image"][:12])


def double_link(root):
    o = root/"run/out"; p = root/"proof31"
    a = o/REF/"fki49_builtin.o"; b = o/"drivers/separate25/built-in.o"
    same = sorted(set(nm(a)) & set(nm(b)))
    check(same == CONFLICTS, "raw overlap mismatch " + str(same))
    dest = p/"not-an-image.o"
    check(not dest.exists(), "negative output exists")
    proc = subprocess.run(["aarch64-linux-gnu-ld","-r","-o",dest,a,b],text=True,capture_output=True)
    errors = sorted(re.findall(r"multiple definition of .([a-zA-Z0-9_]+).;",proc.stderr))
    check(proc.returncode == 1 and errors == same and not dest.exists(), "link did not reject overlap")
    dump(p/"negative.json",dict(v1=sha(a),c25=sha(b),common=same,ld_rejected=errors,
                                   link_rc=proc.returncode,output_exists=False))
    print("PASS expected double-link failure:", ", ".join(same))


def action(root,mode):
    vm = root/"run"; k = vm/"linux"; p = root/"proof31"
    check((root/".fresh31").is_file() and not (k/".git").exists(), "scratch only")
    stage = json.loads((p/"stage/source-check.json").read_text())
    vetted(k/REF, stage["v1"])
    if mode == "prepare":
        inventory(root,"v1",stage)
        double_link(root)
        vetted(p/"stage/joined",stage["joined"])
        shutil.copytree(p/"stage/joined",k/TEST)
        for name, new in (("Makefile",REPLACE),("Kconfig",SOURCE)):
            fn = k/"drivers"/name
            check(not fn.is_symlink() and "dipper_vm31" not in fn.read_text(), "not fresh")
            source = fn.read_text()
            before = ACTUAL if name == "Makefile" else 'source "drivers/dipper_fki49/Kconfig"'
            prior = unique(source,"\n"+before+"\n","")
            h = hashlib.sha256(prior.encode()).hexdigest()
            check(h == {"Makefile":"b1ce11a547066d39f15ba84f479c506e54458e9e4e00fc2ed545f3bb241da3f0",
                        "Kconfig":"59e00abf8c89d4a3c6c3898674da046285443aaf704d9537ef4700a6e55a5210"}[name],
                  "unexpected VM drivers anchor")
            fn.write_text(unique(source,before,new) if name=="Makefile" else source+new+"\n")
    elif mode in CONFIG and mode!="v1":
        inventory(root,mode,stage)
    else:
        raise ValueError("mode")


if __name__ == "__main__":
    action(Path(sys.argv[1]).resolve(),sys.argv[2])
