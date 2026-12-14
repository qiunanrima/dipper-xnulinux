"""Exercise the power set of short normalized programs. No firmware reads."""
import importlib.util
from itertools import product
from pathlib import Path

here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_supply", here / "check_supply.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
if not __debug__:
    raise RuntimeError("assertions must be enabled")
rows = {
    "N": dict(kind="other", size=16, mem=16),
    "H": dict(kind="hash", size=16, mem=16),
    "Z": dict(kind="load", size=0, mem=0),
    "B": dict(kind="load", size=0, mem=16),
    "D": dict(kind="load", size=16, mem=16),
    "T": dict(kind="load", size=1, mem=16),
}
data = dict(schema="mi8-v14-cold-inventory-v1", origin="synthetic",
            source="modem/image", route="kernel-search", on_time="yes",
            owner_ref="held", fallback="off", inventory_complete=True)
layouts, missing = 0, 0
for pattern in product(rows.keys(), repeat=4):
    names = [("modem.b0" + str(i), 1 if mark == "T" else 16)
             for i, mark in enumerate(pattern) if mark in "DT"]
    files = {"modem.mdt": 180, "mba.mbn": 1024, **dict(names)}
    sample = dict(data, files=files, phdrs=[rows[p] for p in pattern])
    out = c.review(sample)
    assert list(files) == out["required_known_by_header_index_not_load_order"], pattern
    expect = "inventory-consistent" if names else "unresolved" if "B" in pattern else "inconsistent"
    assert out["assessment"] == expect, pattern
    layouts += 1
    for key in list(files):
        if not names:
            break
        n = files.pop(key)
        assert key + ":absent" in c.review(sample)["conflicts"], (pattern, key)
        assert c.review(dict(sample, inventory_complete=False))["assessment"] == "unresolved"
        files[key] = n
        missing += 1
print(f"PASS synthetic layouts={layouts} omitted-file pairs (complete/partial)={missing}")
