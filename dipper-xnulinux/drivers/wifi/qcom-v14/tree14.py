#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the Kbuild-selected Qualcomm subtree and a narrow provider partial link."""
import hashlib
import json
from pathlib import Path
from collections import Counter
from check49 import check, digest, HOST, TRIM_SHA, PROVIDERS, Q, OBJ, NEW, REQUIRED, HERE, CFG_SHA, run
from audit49 import Elf, P, PUBLIC, DEP, STAGES

FW = {"request_firmware", "request_firmware_into_buf"}


def norm(names):
    return hashlib.sha256(("\n".join(sorted(names)) + "\n").encode("ascii")).hexdigest()


def moved(before, after):
    # Require the entire ET_REL file to match except 13 source-line fields in
    # __bug_table. audit49 separately proves the exact source line mapping.
    check(before.exec_sha() == after.exec_sha(), "disabled code section changed")
    check(before.names == after.names and before.s == after.s, "section table drift")
    i = before.names.index("__bug_table")
    start, size = before.s[i][4:6]
    check(size % 12 == 0 and len(before.b) == len(after.b), "bug table geometry")
    fields = []
    b = bytearray(before.b)
    for pos in range(start+8, start+size, 12):
        if before.b[pos:pos+2] != after.b[pos:pos+2]:
            fields.append((before.b[pos:pos+2], after.b[pos:pos+2]))
            b[pos:pos+2] = after.b[pos:pos+2]
    check(len(fields) == 13 and b == after.b, "unexpected disabled link delta")
    return Counter(fields)


def check_subtree(root):
    out = {"host_input_sha256": HOST, "config_archive_sha256": TRIM_SHA,
           "kind": "AArch64 ET_REL, not a complete kernel link or a boot test",
           "required_members": sorted(REQUIRED), "providers": {}, "stages": {}}
    evidence = json.loads((HERE/"v14-match.json").read_text())
    witness = evidence["display_v14_public_nosu"]
    check(witness == evidence["input_v14_public_nosu"] and witness["cfg"] == CFG_SHA
          and witness["cfg_bytes"] == (root/"stock/config").stat().st_size
          and witness["aoa_identical"] and witness["delta_count"] == 0 and not witness["delta"]
          and witness["kernel"] == "dc7c38ed3acbd9cf62e76cf9d5f01522ee1cedc7869f8db44bf0d254d3b4fff6",
          "config witness mismatch")
    out["witness_sha256"] = digest(HERE/"v14-match.json")
    pairs = {}
    inputs = {}
    base_order = []
    extra = str(Q / NEW)
    wanted = DEP | FW
    for path, names in PROVIDERS.items():
        name = Path(path).name
        # The same auto.conf (after back_off) must select these objects under
        # their regular obj-y or lib-y rules, independently of named builds.
        objects = run("make", "-sf", "include/config/auto.conf", "-f",
                      root/"linux"/Path(path).parent/"Makefile",
                      "--eval=display:; @echo $(obj-y) $(lib-y)", "display",
                      cwd=root/"out").split()
        check(name in objects, "provider not selected by config: " + name)
        obj = Elf(root / "stock" / name)
        check(names == obj.glob & wanted, "unexpected provider: " + name)
        out["providers"][path] = sorted(names)
    for s in STAGES:
        d = root / s
        entries = (d / "members").read_text().splitlines()
        hashes = [line.split() for line in (d / "member-digests").read_text().splitlines()]
        check([t for h, t in hashes] == entries and len(set(entries)) == len(entries),
              "link order or duplicated object")
        inputs[s] = {t:h for h,t in hashes}
        active = s == "enabled"
        check(entries.count(extra) == int(active) and
              all(str(Q / n) in entries for n in (REQUIRED | set(OBJ))), "missing link member")
        if s == "stock":
            base_order = list(entries)
            out["baseline_members_in_order"] = entries
        check([x for x in entries if x != extra] == base_order, "existing input order drift")
        for name in (*OBJ, *((NEW,) if active else ())):
            check(inputs[s][str(Q / name)] == digest(d / name), "leaf identity")
        for name in ["host.o", *(Path(t).name for t in PROVIDERS)]:
            check(digest(d/name) == digest(root/"stock"/name), "independent target changed")
        q, m = pairs[s] = (Elf(d/"qcom.o"), Elf(d/"qcom_providers.o"))
        check(q.und & wanted == wanted, "not all six external symbols used")
        check(m.glob & wanted == wanted and not m.und & wanted, "provider partial link unresolved")
        for idx, e in enumerate((q, m)):
            base = pairs["stock"][idx]
            check(e.und == base.und and not PUBLIC & e.und, "new external dependency")
            check(e.glob == base.glob | (PUBLIC if active else set()), "unexpected globals")
            check(e.glob & PUBLIC == (PUBLIC if active else set()), "internal hooks")
            if not active:
                check(P.encode() not in e.b and b"mi8w1 " not in e.b, "disabled observer")
        out["stages"][s] = {
            "n_inputs": len(entries),
            "link_members_sha256": digest(d/"members"),
            "link_member_digests_sha256": digest(d/"member-digests"),
            "qcom_exec_sha256": q.exec_sha(),
            "qcom_undefined_count": len(q.und),
            "qcom_undefined_names_sha256": norm(q.und),
            "qcom_with_providers_undefined_count": len(m.und),
            "qcom_with_providers_undefined_names_sha256": norm(m.und),
            "unresolved_observer_hooks": len(q.und & PUBLIC),
            "unresolved_targeted_provider_symbols": len(m.und & wanted),
        }
    base = inputs["stock"]
    for s in STAGES[1:]:
        changed = {t for t in base if base[t] != inputs[s][t]}
        expected = set(OBJ) if s == "enabled" else set(OBJ)-{"subsystem_notif.o"}
        check(changed == {str(Q/n) for n in expected}, "unrelated subtree object changed")
    leaf_delta = sum((moved_part(root/"stock"/n, root/"default"/n) for n in OBJ), Counter())
    for j in (0, 1):
        stock, off, on, back = (pairs[s][j] for s in STAGES)
        check(leaf_delta == moved(stock, off), "linked bug_entry.line contents")
        check(off.b == back.b and inputs["default"] == inputs["back_off"], "stale link")
        check(on.exec_sha() != off.exec_sha(), "enabled observer not in executable sections")
    out["off_only_changes_bug_line_fields"] = sum(leaf_delta.values())
    out["back_off_matches_default"] = True
    out["enabled_new_undefined_count"] = 0
    return out


def moved_part(before_file, after_file):
    b, a = Elf(before_file), Elf(after_file)
    if b.b == a.b:
        return Counter()
    i = b.names.index("__bug_table")
    start, size = b.s[i][4:6]
    return Counter((b.b[p:p+2],a.b[p:p+2]) for p in range(start+8,start+size,12)
                   if b.b[p:p+2] != a.b[p:p+2])


def stable_result(root, leaf):
    # strcmp.S inherits path-bearing DWARF in this 4.9 tree even with -g0.
    # Keep raw within-run equality checks. Compare only those two files via
    # checked objcopy stdout, never writing a stripped input to the build.
    import subprocess
    leaf["subtree"] = check_subtree(root)
    leaf["strip_debug_for_hash_only"] = {}
    for s in STAGES:
        vals = {}
        for n in ("strcmp.o", "qcom_providers.o"):
            f = root / s / n
            raw = leaf["objects_sha256"][s].pop(n)
            b = subprocess.check_output(["llvm-objcopy", "--strip-debug", f, "-"])
            check(digest(f) == raw and str(root).encode() not in b and b.startswith(b"\x7fELF"),
                  "failed to normalize debug-only paths")
            vals[n] = hashlib.sha256(b).hexdigest()
        leaf["strip_debug_for_hash_only"][s] = vals
    return leaf
