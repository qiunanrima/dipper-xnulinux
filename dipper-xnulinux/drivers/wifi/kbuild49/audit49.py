#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static checks on this exact AArch64 Dipper build; never load or run kernel objects."""
from collections import Counter
import difflib
import hashlib
import struct
from check49 import Q, OBJ, NEW, PATCH_SHA, TAR_SHA, TOOLS_SHA, CFG_SHA, WATCH, digest, check, run

P = "xnl49_mpss_"
PUBLIC = {P + x for x in ("first", "result", "note", "show")}
DEP = {"_raw_spin_lock_irqsave", "_raw_spin_unlock_irqrestore", "scnprintf", "strcmp"}
EXTRA = {
    "subsystem_restart.o": Counter({P + "note": 6, P + "show": 1, "strcmp": 1}),
    "subsystem_notif.o": Counter({P + "note": 1}),
    "peripheral-loader.o": Counter({P + "first": 1, P + "result": 1}),
}
STAGES = ("stock", "default", "enabled", "back_off")


def zname(data, i):
    return data[i:data.index(0, i)].decode("ascii")


class Elf:
    """Trusted local ELF64 little-endian relocatable output only, not a general parser."""
    def __init__(self, path):
        b = path.read_bytes()
        check(b[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", b, 16) == (1, 183),
              "not AArch64 LE ET_REL")
        self.b = b
        start, = struct.unpack_from("<Q", b, 40)
        size, n, si = struct.unpack_from("<3H", b, 58)
        check(size == 64 and 0 < si < n and start + 64*n <= len(b), "bad section table")
        self.s = [struct.unpack_from("<II4QIIQQ", b, start + j*64) for j in range(n)]
        names = self.take(si)
        self.names = [zname(names, ent[0]) for ent in self.s]
        sym = self.names.index(".symtab")
        strings = self.take(self.s[sym][6])
        self.syms = [(zname(strings, name), info, sec, val, sz)
                     for name, info, _, sec, val, sz in struct.iter_unpack("<IBBHQQ", self.take(sym))]
        self.relas = {}
        self.calls = []
        for i, ent in enumerate(self.s):
            if ent[1] != 4:
                continue
            check(ent[6] == sym and ent[9] == 24, "unrecognized relocation")
            target = self.names[ent[7]]
            for off, info, add in struct.iter_unpack("<QQq", self.take(i)):
                name, _, sec, val, _ = self.syms[info >> 32]
                rtype = info & 0xffffffff
                self.relas[(target, off)] = (rtype, sec, val + add)
                if rtype in (282, 283):  # R_AARCH64_JUMP26, R_AARCH64_CALL26
                    self.calls.append(name)
        self.und = set(run("llvm-nm", "-u", "-j", path).split())
        self.glob = set(run("llvm-nm", "--defined-only", "-g", "-j", path).split())

    def take(self, i):
        ent = self.s[i]
        check(ent[1] != 8, "NOBITS is not stored")
        return self.b[ent[4]:ent[4] + ent[5]]

    def sym(self, name):
        found = [(idx, value, size) for n, _, idx, value, size in self.syms if n == name]
        check(len(found) == 1, "symbol mismatch: " + name)
        return found[0]

    def exec_sha(self):
        h = hashlib.sha256()
        for i, ent in enumerate(self.s):
            if ent[2] & 4:
                h.update(self.names[i].encode() + b"\0" + self.take(i))
        return h.hexdigest()


def compare_default(before, after, old_c, new_c):
    check(before.exec_sha() == after.exec_sha(), "disabled executable changed")
    check(P.encode() not in after.b and b"mi8w1 " not in after.b, "disabled hook remains")
    check(len(before.b) == len(after.b), "disabled size changed")
    if before.b == after.b:
        return 0
    # Compare the raw file, including all flags, relocations and symbol tables.
    # Permit only source-line changes that match actual insertions at the same C lines.
    lookup = {}
    for op, i, j, x, y in difflib.SequenceMatcher(
            None, old_c.splitlines(), new_c.splitlines(), autojunk=False).get_opcodes():
        check(op in ("equal", "insert"), "non-additive hook")
        if op == "equal":
            lookup.update({line + 1: x + line - i + 1 for line in range(i, j)})
    off, num = before.s[before.names.index("__bug_table")][4:6]
    check(num % 12 == 0, "unexpected bug_entry layout")
    expected = bytearray(before.b)
    changed = 0
    for pos in range(off + 8, off + num, 12):
        a, = struct.unpack_from("<H", before.b, pos)
        b, = struct.unpack_from("<H", after.b, pos)
        if a != b:
            check(lookup.get(a) == b, "not a mapped bug_entry.line")
            struct.pack_into("<H", expected, pos, b)
            changed += 1
    check(expected == after.b, "disabled object has more than source line differences")
    return changed


def attribute(e):
    # This exact target: struct device_attribute is 32 bytes, mode @8, show @16, store @24.
    idx, offset, total = e.sym("subsys_attrs")
    check(total == 256 and e.names[idx] == ".data", "unexpected attribute table")
    attrs = e.take(idx)
    mode, = struct.unpack_from("<H", attrs, offset + 8)
    rtype, sec, where = e.relas[(".data", offset)]
    check(rtype == 257 and zname(e.take(sec), where) == "xnl49_mpss", "wrong attribute name")
    code, start, _ = e.sym("xnl49_mpss_attr")
    check(mode == 0o400 and e.relas[(".data", offset + 16)] == (257, code, start),
          "not a read-only getter")
    check(attrs[offset+24:offset+32] == bytes(8) and
          (".data", offset + 24) not in e.relas, "unexpected store callback")
    return "0400, show only, no store or store relocation"


def audit(root, k):
    cfg = {s: (root / s / "config").read_text() for s in STAGES}
    check(digest(root / "stock/config") == CFG_SHA, "configuration provenance")
    base = cfg["stock"]
    off, on = f"# CONFIG_{WATCH} is not set\n", f"CONFIG_{WATCH}=y\n"
    check(cfg["default"].count(off) == 1 and cfg["default"].replace(off, "") == base
          and cfg["default"].replace(off, on) == cfg["enabled"]
          and cfg["back_off"] == cfg["default"], "configuration drift")
    for opt in ("SYSFS=y", "MSM_SUBSYSTEM_RESTART=y", "MSM_PIL=y",
                "MSM_PIL_MSS_QDSP6V5=y", "ICNSS=y", "DEBUG_BUGVERBOSE=y",
                "GENERIC_BUG_RELATIVE_POINTERS=y", "MACH_XIAOMI_E1N=y",
                "ARM64_4K_PAGES=y", "ARM64_VA_BITS=39", "PREEMPT=y", "HZ=100"):
        check("CONFIG_" + opt in base.splitlines(), "missing board option " + opt)
    result = {"release": "4.9.337-perf", "archive_sha256": TAR_SHA, "patch_sha256": PATCH_SHA,
              "toolchain_manifest_sha256": TOOLS_SHA, "scope": "Dipper Kbuild objects, not image/driver runtime",
              "configuration_sha256": {s: digest(root/s/"config") for s in STAGES},
              "objects_sha256": {s: {p.name: digest(p) for p in sorted((root/s).glob("*.o"))}
                                 for s in STAGES}, "comparisons": {}}
    for n in OBJ:
        stock, default, enabled, back = (Elf(root / s / n) for s in STAGES)
        check(default.b == back.b, "toggle back differed")
        count = compare_default(stock, default, (root / n).with_suffix(".c").read_bytes(),
                                (k / Q / n).with_suffix(".c").read_bytes())
        expected = {"peripheral-loader.o": 6, "subsystem_notif.o": 0, "subsystem_restart.o": 7}
        check(count == expected[n], "unexpected line movement")
        check(Counter(enabled.calls) == Counter(stock.calls) + EXTRA[n], "call targets changed")
        check(enabled.glob == stock.glob and enabled.und == (stock.und | (set(EXTRA[n]) & PUBLIC)),
              "unexpected global or imported symbol")
        result["comparisons"][n] = {"same_exec_sections_sha256": default.exec_sha(),
            "only_changed_bug_line_fields": count, "back_off_matches_default": True,
            "direct_call_relocation_delta_enabled": dict(EXTRA[n])}
        if n == "subsystem_restart.o":
            result["attribute"] = attribute(enabled)
        if n == "peripheral-loader.o":
            filtered = [name for name in enabled.calls if name in PUBLIC or name == "request_firmware"]
            check(filtered == [P + "first", "request_firmware", P + "result"], "PIL bracket mismatch")
            result["existing_call_bracket"] = filtered
    observer = Elf(root / "enabled" / NEW)
    check(observer.und == DEP and observer.glob == PUBLIC, "observer interface drift")
    check(not any(any(s in name for s in ("ksymtab", "initcall", ".init.", ".exit."))
                  for name in observer.names), "new export or registration")
    result["observer_deps"] = sorted(DEP)
    result["observer_internal_hooks"] = sorted(PUBLIC)
    stock, default, enabled, back = (Elf(root / s / "merge.o") for s in STAGES)
    check(stock.und == default.und and default.b == back.b, "off link drift")
    check(not PUBLIC.intersection(enabled.und) and enabled.glob == stock.glob | PUBLIC,
          "internal references not resolved")
    check(enabled.und == stock.und | {"scnprintf"}, "unexpected new merge external references")
    result["merge"] = {"kind": "ld.lld -r, not final kernel link",
                       "stock_undefined_count": len(stock.und), "enabled_undefined_count": len(enabled.und),
                       "only_extra_undefined": "scnprintf", "unresolved_watch_hooks": 0}
    return result
