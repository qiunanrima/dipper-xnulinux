#!/usr/bin/env python3
"""Compare to the exact Dipper probe kernel configuration that booted in v2/v6."""
import hashlib
import json
import re
import sys
from pathlib import Path

PINNED_SEED_SHA = "52fe59b91f15009e10ac9f2018aadaf6124ff442caa6b59b927e79e6addccd60"
DISABLED = frozenset("""
ANDROID_BINDER_IPC ASHMEM SDCARD_FS UID_SYS_STATS CPU_FREQ_TIMES PROC_UID
PPPOLAC PPPOPNS
""".split())
TRANSITIVE = frozenset(("ANDROID_BINDER_DEVICES",))


def read_config(raw):
    return {m[1]: m[2] for line in raw.decode().splitlines()
            if (m := re.fullmatch(r'CONFIG_(\w+)=(.*)', line))}


def audit(base, candidate):
    a, b = Path(base).read_bytes(), Path(candidate).read_bytes()
    if hashlib.sha256(a).hexdigest() != PINNED_SEED_SHA:
        raise SystemExit("not the exact physical-test probe configuration")
    before, after = map(read_config, (a, b))
    delta = {k: [before.get(k, "n"), after.get(k, "n")]
             for k in sorted(before.keys() | after.keys())
             if before.get(k, "n") != after.get(k, "n")}
    expected = DISABLED | TRANSITIVE
    if set(delta) != expected or any(final != "n" for _, final in delta.values()):
        raise SystemExit(f"unexpected effective config changes: {delta}")
    if any(delta[k][0] != "y" for k in DISABLED):
        raise SystemExit("requested removals did not start enabled")
    assert delta["ANDROID_BINDER_DEVICES"][0] == '"binder,hwbinder,vndbinder"'
    print(json.dumps({"variant": "android-only-slim",
                      "probe_config_sha256": PINNED_SEED_SHA,
                      "candidate_config_sha256": hashlib.sha256(b).hexdigest(),
                      "explicit_removals": sorted(DISABLED),
                      "transitive_removals": sorted(TRANSITIVE),
                      "effective_delta": delta}, indent=2))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: audit-lineage-android-only.py PROBE_ONLY_CONFIG CANDIDATE_CONFIG")
    audit(*sys.argv[1:])
