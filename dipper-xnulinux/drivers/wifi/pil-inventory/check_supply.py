"""Dipper v14/4.9 cold MPSS file inventory: normalized metadata only.

The program reads one bounded JSON object from stdin, not actual files.
No ELF/firmware parser, no network/device/kernel interface, no execution.
"""
import json
import re
import sys

LIMIT = 64 * 1024
MAX_HEADERS = 256  # Local review budget, not a Qualcomm limit.
UINT32 = (1 << 32) - 1
MBA_MAX = 1024 * 1024
BASE = ("modem.mdt", "mba.mbn")
LATER = ("modemr.jsn", "modemuw.jsn", "wlanmdsp.mbn")
NAMES = BASE + LATER + ("mba.b00", "modem.mbn", "msadp")
SEG = re.compile(r"modem\.b(?:[0-9]{2}|[1-9][0-9]{2})")
CHOICES = {
    "schema": ("mi8-v14-cold-inventory-v1",),
    "origin": ("synthetic", "redacted-observation"),
    "source": ("modem/image", "unknown"),
    "route": ("kernel-search", "uevent-helper", "not-provided", "unknown"),
    "on_time": ("yes", "no", "unknown"),
    "owner_ref": ("held", "released", "unobserved", "unknown"),
    "fallback": ("off", "responsive", "no-responder", "unknown"),
}
FIELDS = set(CHOICES) | {"inventory_complete", "files", "phdrs"}
HEADER = {"kind", "mem", "size"}


def require(condition):
    if not condition:
        raise ValueError("invalid metadata")


def pairs(items):
    obj = {}
    for key, value in items:
        require(key not in obj)
        obj[key] = value
    return obj


def is_count(value):
    return type(value) is int and 0 <= value <= UINT32


def valid_name(name):
    if type(name) is not str:
        return False
    return name in NAMES or (
        SEG.fullmatch(name) is not None and int(name[7:]) < MAX_HEADERS
    )


def review(data):
    require(type(data) is dict and set(data) == FIELDS)
    for field, allowed in CHOICES.items():
        require(type(data[field]) is str and data[field] in allowed)
    files = data["files"]
    complete = data["inventory_complete"]
    require(type(complete) is bool)
    require(type(files) is dict and len(files) <= len(NAMES) + MAX_HEADERS)
    require(all(valid_name(k) and is_count(v) for k, v in files.items()))
    headers = data["phdrs"]
    require(headers is None or (type(headers) is list and len(headers) <= MAX_HEADERS))

    bad, gaps, notes = [], [], []
    required = list(BASE)
    if headers is None:
        gaps.append("program-table-unavailable")
    else:
        if not headers:
            bad.append("empty-program-table")
        segment_count = 0
        for index, row in enumerate(headers):
            require(type(row) is dict and set(row) == HEADER)
            require(row["kind"] in ("load", "hash", "other"))
            require(is_count(row["mem"]) and is_count(row["size"]))
            if row["kind"] != "load" or not row["mem"]:
                continue
            segment_count += 1
            if row["size"] > row["mem"]:
                bad.append(f"header-{index}:file-exceeds-memory")
                continue
            if not row["size"]:
                continue  # Pure BSS; no segment file.
            name = f"modem.b{index:02d}"
            required.append(name)
            if name in files and files[name] != row["size"]:
                bad.append(name + ":wrong-length")
        if headers and not segment_count:
            bad.append("no-loadable-memory")
        elif segment_count and len(required) == len(BASE):
            gaps.append("no-file-backed-load-to-verify")

    if "modem.mdt" in files:
        minimum = 52 + 32 * (len(headers) if headers is not None else 1)
        if files["modem.mdt"] < minimum:
            bad.append("modem.mdt:too-short-for-elf32-table")
    elif "modem.mbn" in files:
        notes.append("merged-mainline-file-does-not-replace-modem.mdt")
    if files.get("mba.mbn", 0) > MBA_MAX:
        bad.append("mba.mbn:above-1MiB")
    if "mba.b00" in files and "mba.mbn" not in files:
        notes.append("legacy-mba-name-does-not-match-v14")
    if not complete:
        gaps.append("partial-inventory")
    for name in required:
        if name not in files:
            if complete:
                bad.append(name + ":absent")
            else:
                gaps.append(name + ":not-in-sample")
        elif not files[name]:
            bad.append(name + ":empty")

    if data["source"] == "unknown":
        gaps.append("source-unverified")
    route, on_time, owner, fallback = (
        data[k] for k in ("route", "on_time", "owner_ref", "fallback")
    )
    if route == "not-provided":
        bad.append("provider-missing")
    elif route == "unknown":
        gaps.append("search-route-unverified")
    if on_time == "no":
        bad.append("provider-too-late")
    elif on_time == "unknown":
        gaps.append("provider-timing-unverified")
    if owner == "released":
        bad.append("owner-not-held")
    elif owner != "held":
        gaps.append("owner-not-established")
    if fallback == "unknown":
        gaps.append("helper-behaviour-unverified")
    if route == "uevent-helper" and fallback in ("off", "no-responder"):
        bad.append("helper-route-unavailable")
    if fallback == "no-responder" and "msadp" not in files:
        notes.append("optional-miss-may-wait-for-fallback")
    if "msadp" in files:
        notes.append("optional-policy-not-evaluated")
    if any(SEG.fullmatch(name) and name not in required for name in files):
        notes.append("unmatched-split-file-not-counted")

    return {
        "scope": "dipper-v14-4.9-cold-inventory-only",
        "origin": data["origin"],
        "assessment": "inconsistent" if bad else "unresolved" if gaps else "inventory-consistent",
        "required_known_by_header_index_not_load_order": required,
        "conflicts": bad,
        "unknowns": gaps,
        "advisories": notes,
        "secondary_candidates_only": {
            k: ("listed" if files.get(k) else "empty" if k in files else
                "not-listed" if complete else "unknown") for k in LATER
        },
        "not_tested": ["contents", "authenticity", "load", "power", "transport", "WLFW", "wifi"],
    }


def no_number(_):
    raise ValueError("invalid number")


def parse(raw):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                     parse_float=no_number, parse_constant=no_number)
    return review(obj)


def main():
    try:
        result = parse(sys.stdin.buffer.read(LIMIT + 1))
    except (ValueError, TypeError, RecursionError, OverflowError, OSError):
        print('{"error":"invalid-metadata"}')
        return 2
    print(json.dumps(result, sort_keys=True, ensure_ascii=True, separators=(",", ":")))
    return {"inventory-consistent": 0, "unresolved": 3, "inconsistent": 4}[result["assessment"]]


if __name__ == "__main__":
    sys.exit(main())
