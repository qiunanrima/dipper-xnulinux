#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prepare C31 off-tree. Never accept a path to a checkout."""
import difflib, hashlib, json, os, re, shutil, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from seal31 import sha, pin, check, ARCHIVES

D = Path("drivers/dipper_fki49")
HELPERS = ["fki_cpu_mpidr", "fki_events", "fki_blob_get", "fki_blob_put", "fki_fatal_signal_pending"]
CONFLICTS = sorted(("fki49_hostcall_v8 fki49_drain_console fki_caps fki_version "
                    "fki_counter fki_counter_frequency fki_cpu_id fki_log fki_num_cpus "
                    "fki_realtime fki_thread_should_stop").split())


def contents(path):
    return {f.name: sha(f) for f in path.iterdir() if f.is_file()}


def dump(fn, payload):
    with fn.open("x") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")


def match(p, value):
    check(p.is_file() and not p.is_symlink() and p.read_text() == value, "bytes " + p.name)


def unique(s, a, b):
    check(s.count(a) == 1, "ambiguous source anchor: " + a[:50])
    return s.replace(a, b)


def segment(s, a, b):
    i = s.index(a)
    return s[i:s.index(b, i+len(a))]


def apply_check(folder, patch, include=None, expected=True, apply=False):
    cmd = ["git", "apply", "--no-index", "--whitespace=nowarn"]
    if not apply:
        cmd.append("--check")
    if include:
        cmd.append("--include=" + str(D/include))
    p = subprocess.run(cmd + [str(patch)], cwd=folder, capture_output=True, text=True)
    if expected:
        check(p.returncode == 0, p.stderr)
    else:
        check(not apply and p.returncode != 0 and str(D/include) in p.stderr and
              ("patch does not apply" in p.stderr or "No such file" in p.stderr),
              "not the expected conflict: " + p.stderr)
    return "clean" if p.returncode == 0 else ("missing" if "No such file" in p.stderr else "context")


def build_v1(base, out):
    c29, inp = base/"c29", base/"inputs"
    meta = json.loads((c29/"evidence.json").read_text())
    v = out/D
    v.mkdir(parents=True)
    stage = out/"upstream"
    stage.mkdir()
    for filename, h in meta["inputs"].items():
        pin(inp/filename, h)
    for name in ("Kconfig", "Makefile", "supervisor.c", "reference.h", "drain.c",
                 "fki49_port.c", "fki49_priv.h"):
        shutil.copyfile(inp/name, v/name)
    for a, b in (("fki_common.c","fki-ko_fki_common.c"),
                 ("upstream_fki.h","fki-ko_fki.h"),
                 ("linux64_abi.h","xnu-patches_include_linux64_abi.h"),
                 ("linux_drivers_fki_fki.c","linux_drivers_fki_fki.c")):
        shutil.copyfile(inp/a, stage/b)
    subprocess.run([sys.executable, "-IB", inp/"extract.py", stage, v],check=True)
    patch = c29/"readiness49.patch"
    pin(patch, meta["patch"])
    apply_check(out, patch)
    apply_check(out, patch, apply=True)
    check(contents(v) == meta["generated"], "C29 output SHA mismatch")
    return v


def check_source(base, out, c):
    v = build_v1(base, out)
    checksha = json.loads((base/"c25/evidence25.json").read_text())["build"]["on"]["fragments"]
    for name, h in checksha.items():
        pin(c/name, h)
    for name in ("fki49_priv.h","linux64_abi.h","upstream_fki.h","reference.h"):
        match(c/name, (v/name).read_text())
    v1 = (v/"supervisor.c").read_text()
    for name in ("serviceguard.inc", "c24_time.inc", "service996.inc"):
        check(v1.count((c/name).read_text()) == 1, "protocol divergence: " + name)
    check((c/"fki_version.inc").read_text() in (v/"fki49_port.c").read_text(),
          "different version/caps")
    check((c/"fki_log.inc").read_text() in (v/"upstream_selected.inc").read_text(),
          "different log")
    c23 = base/"c25/console23.patch"
    v5 = base/"inputs/owner-to-events-v5.patch"
    failures = {}
    for patch, expectations in [(v5, {"Kconfig":False, "Makefile":False,
                                      "supervisor.c":False, "fki49_port.c":True}),
                                (c23, {"Kconfig":False, "offer.inc":False, "drain.c":True})]:
        failures[patch.name] = {n:apply_check(out, patch, n, ok) for n,ok in expectations.items()}
    # Verify the two clean hunks against independent postimage identities;
    # do not activate the V5 port or assume that clean means compatible.
    minimal = out/"two-hunks"
    (minimal/D).mkdir(parents=True)
    for f, patch in (("drain.c", c23), ("fki49_port.c", v5)):
        shutil.copyfile(v/f, minimal/D/f)
        apply_check(minimal, patch, f, apply=True)
    match(minimal/D/"drain.c", (c/"drain.c").read_text())
    check(sha(minimal/D/"fki49_port.c") + "  drivers/dipper_fki49/fki49_port.c"
          in (base/"inputs/RESULT.sha256").read_text(), "V5 port clean but different")
    return v, failures


def delta(before, after, name):
    path = "drivers/dipper_vm31/" + name
    return "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                        "a/" + path, "b/" + path, n=3))


def compose(v, c, joined, report):
    joined.mkdir()
    for name in ("fki49_port.c", "upstream_selected.inc", "upstream_fki.h", "linux64_abi.h",
                 "fki49_priv.h", "reference.h", "readiness49.c", "readiness49.h"):
        shutil.copyfile(v/name, joined/name)
    for name in ("offer.inc", "console23.h", "console23.inc", "drain.c",
                 "timer20.c", "timer20.h", "observe21.c", "observe21.h",
                 "chan49_event.inc", "service810.inc", "post.inc", "c5-storage.inc"):
        shutil.copyfile(c/name, joined/name)
    for name in ("scope31.inc","bridge31.inc","hook31.inc"):
        shutil.copyfile(HERE/name, joined/name)
    shutil.copyfile(HERE/"Kconfig.vm31", joined/"Kconfig")
    shutil.copyfile(HERE/"Makefile.vm31", joined/"Makefile")
    # Use only the already stated synthetic parent from C25. No replacement
    # of real owner/cancel or ADT. V1 owns the slot, snapshot and owner.
    head = (c/"c25_head.inc").read_text()
    skeleton = "typedef fki_u64 xnl64;\nstatic xnl64 verified_generation;\n"
    skeleton += segment(head, "/* Missing parent-only", "int fki_cpu_id(")
    skeleton += "unsigned long xnl49_post_private(u64 gen);\n"
    lib = (c/"c25_services.inc").read_text()
    mp = segment(lib, "static int fki_cpu_map(", "int fki_num_cpus(")
    check(mp in (v/"fki49_port.c").read_text(), "CPU selector differs")
    skeleton += mp
    skeleton += lib[lib.index("int fki_fatal_signal_pending("):]
    skeleton += segment(head, "/* A synthetic stop", "static unsigned long xnl49_service(")
    for fn in HELPERS:
        check(skeleton.count(" " + fn + "(") == 1, "helper drift: " + fn)
    (joined/"synthetic31.inc").write_text(skeleton)
    old = (v/"supervisor.c").read_text()
    # Exactly one V1 owner, direct probe, V1 #812/#996/#992 bodies and guards,
    # and the C5 post wrapper. Hook only records local test opcodes after guard.
    h = 'unsigned long fki49_hostcall_v8(unsigned long op,unsigned long a1,unsigned long a2)'
    new = unique(old, h, '#include "scope31.inc"\n#include "synthetic31.inc"\n\n'
                 'static unsigned long xnl49_service(unsigned long op,unsigned long a1,unsigned long a2)')
    new = unique(new, "\tswitch(op) {\n", '#include "hook31.inc"\n\tswitch(op) {\n#include "service810.inc"\n')
    old_probe = "static int probe_worker(void *unused)"
    new = unique(new, old_probe, '#include "post.inc"\n' + old_probe)
    new = unique(new, "late_initcall(run_fki49);", '#include "cycle25.c"\n#include "bridge31.inc"')
    check(segment(old, old_probe, "late_initcall(run_fki49)") in new, "V1 run body changed")
    (joined/"supervisor.c").write_text(new)
    diff = delta(old, new, "supervisor.c")

    cycle = (c/"cycle25.c").read_text()
    inc = segment(cycle, '#include "c25_head.inc"', '#ifdef CONFIG_XNL49_DIPPER_CONSOLE23')
    check("fki_u64 fki_counter_frequency(void)" in inc, "wrong clock")
    body = unique(cycle, inc, "/* Joined VM: services and frequency come from V1. */\n")
    init = "static int __init c25_init(void)"
    body = unique(body, init, "static int c31_case(struct t20_state *, u64, enum scenario, struct r49_batch *);\n" + init)
    body = unique(body, "\tstruct t20_state timer = { 0 };",
                  "\tstruct r49_batch batch = { 0 };\n\tstruct t20_state timer = { 0 };")
    body = unique(body, "rc = run_case(&timer, hz, n);", "rc = c31_case(&timer, hz, n, &batch);")
    body = unique(body, "\treturn 0;\n}\nlate_initcall(c25_init);", "\treturn rc;\n}")
    (joined/"cycle25.c").write_text(body)
    diff += delta(cycle, body, "cycle25.c")
    (report/"vm-only.diff").write_text(diff)
    check(segment(cycle,"static int run_inner(", init) in body,
          "changed the C25 scenario bodies")
    # Verify the exact diff in a second directory; no host tree changes.
    replay = report/"overlay-check"
    path = replay/"drivers/dipper_vm31"
    path.mkdir(parents=True)
    (path/"supervisor.c").write_text(old)
    (path/"cycle25.c").write_text(cycle)
    apply_check(replay, report/"vm-only.diff")
    apply_check(replay, report/"vm-only.diff", apply=True)
    match(path/"supervisor.c",new)
    match(path/"cycle25.c",body)


def prepare(root, work):
    base, c = root/"sealed", root/"c25proof/source/on"
    work.mkdir(mode=0o700)
    v, result = check_source(base, work/"v1", c)
    joined = work/"joined"
    compose(v, c, joined, work)
    raw = work/"separate"
    raw.mkdir()
    for f in c.iterdir():
        check(f.is_file() and not f.is_symlink(), "unexpected generated input")
        shutil.copyfile(f, raw/f.name)
    evidence = json.loads((base/"c25/evidence25.json").read_text())
    flags = evidence["build"]["on"]["build_flags"]
    (raw/"Makefile").write_text("\n".join(flags) + "\n")
    dump(work/"source-check.json", {"conflicts":result, "v1":contents(v),
                                   "joined":contents(joined),
                                   "vm_only_diff":sha(work/"vm-only.diff"),
                                   "shared":["fki49_hostcall_v8","fki49_drain_console"],
                                   "fixture_localized":sorted(HELPERS)})
    print("PASS preserved V1 probe/diagnostic, guards, C5 wait and C25 case bodies. Preflight:",result)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("assemble31.py RUN-ROOT NEW-OUTPUT")
    prepare(*(Path(p).absolute() for p in sys.argv[1:]))
