#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Optional symbol-name contrast against a DIFFERENT historical off build."""
from check49 import digest, check, CFG_SHA
from audit49 import Elf

MAP_SHA = "8fc9cb4a428df6dbc983369beacf3c795cf6e5398d0a14c9aeac9d15c06b0f14"
OLD_CONFIG_SHA = "632a00dd09d5fa273eea6c9fdc016cc39ae31b6adbda98e6a0475314169b7e8a"


def config(path):
    out = {}
    for line in path.read_text().splitlines():
        if line.startswith("CONFIG_"):
            name, sep, val = line.partition("=")
            check(sep and name not in out, "duplicate or invalid setting")
            out[name] = val
        if line.startswith("# CONFIG_") and line.endswith(" is not set"):
            name = line.split()[1]
            check(name not in out, "duplicate unset option")
            out[name] = "n"
    return out


def label(v):
    return v if v in ("y", "m", "n", None) else "nonbool"


def compare(root, old_cfg, old_map):
    v14 = root / "stock" / "config"
    check(digest(v14) == CFG_SHA and digest(old_cfg) == OLD_CONFIG_SHA
          and digest(old_map) == MAP_SHA, "not C35P back-off contrast")
    c, v = config(old_cfg), config(v14)
    delta = {n: [label(c.get(n)), label(v.get(n))] for n in sorted(set(c)|set(v))
             if c.get(n) != v.get(n)}
    assigned = [n for n in delta if c.get(n) not in (None, "n") or v.get(n) not in (None, "n")]
    check(len(assigned) == 14 and len(delta) == 17, "wrong configuration pair")
    names = set()
    with old_map.open("r", encoding="ascii") as f:
        for line in f:
            items = line.split()
            if len(items) == 3 and items[1] in {"T","W","V","D","B","R","A","G","S"}:
                names.add(items[2])
    report = {"scope": "C35P back-off, not v14. Name match only, not a link/ABI/boot proof.",
              "old_config_sha256": OLD_CONFIG_SHA, "old_system_map_sha256": MAP_SHA,
              "v14_config_sha256": CFG_SHA, "active_assignment_delta_count": len(assigned),
              "all_option_delta_count": len(delta), "C35P_then_v14": delta, "enabled_matches": {}}
    for n in ("qcom.o","qcom_providers.o"):
        required = Elf(root / "enabled" / n).und
        report["enabled_matches"][n] = {"required": len(required), "names_found": len(required & names)}
        check(required <= names, "external name missing in comparison map")
    return report
