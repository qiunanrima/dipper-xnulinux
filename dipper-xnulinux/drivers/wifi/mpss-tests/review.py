"""Single-sample, offline review. No file paths, raw logs, boot IDs or devices."""
import json
import re
import sys

LIMIT = 192
FIELDS = "notify req start ok fail last held mdt first invalid".split()
SNAP = re.compile("mi8w1" + "".join(
    " " + name + "=(0|[1-9][0-9]{0,4})" for name in FIELDS
))
ERR = re.compile(r"modem: Failed to locate modem\.mdt\(rc:-([1-9][0-9]{0,3})\)")
OUTCOME = ("not-observed", "pending", "request-returned-success",
           "failed-ENOENT", "failed-EAGAIN-cause-ambiguous",
           "failed-ETIMEDOUT", "failed-other")
OLD = {
    "debugging: __subsystem_get: modem": "consumer-api-entered-only",
    "event_name=before_init_image fw_name=modem": "passed-early-metadata-checks",
    "modem: Brought out of reset": "reset-reported-only",
    "v14:offlining-zero": "no-covered-evidence",
}


def need(condition):
    if not condition:
        raise ValueError("invalid sample")


def review(raw):
    need(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    line = raw.decode("ascii").removesuffix("\n").removesuffix("\r")
    need("\n" not in line and "\r" not in line)
    base = {
        "identity": "not-recorded",
        "wifi": "not-tested",
        "reference": "unknown",
        "first_mdt": "unknown",
        "transport": "not-tested",
    }
    err = ERR.fullmatch(line)
    if line in OLD or err:
        if err:
            code = int(err.group(1))
            need(code <= 4095)
            event = OUTCOME[{2: 3, 11: 4, 110: 5}.get(code, 6)]
        else:
            event = OLD[line]
        return dict(base, mode="v14-one-fragment", observation=event,
                    chronology="cannot-order-fragments")

    match = SNAP.fullmatch(line)
    need(match is not None)
    n, q, start, ok, fail, last, held, mdt, first, invalid = (
        int(item) for item in match.groups()
    )
    need(max(n, q, start, ok, fail, last, held, mdt, first, invalid) <= 65535)
    need(first < len(OUTCOME) and held <= 1 and invalid <= 1)
    base["mode"] = "single-passive-snapshot"
    if invalid:
        return dict(base, observation="unusable-registration-or-counter-boundary")
    # Standalone coherent sample. Never combine moments, callers or boots.
    need(start <= q and ok + fail <= q)
    need(last + held <= ok and last + held <= start)
    need(not ok or last or held)
    need(bool(mdt) == bool(first))
    if not q:
        observed = "no-consumer-call-observed"
        if n and not mdt:
            observed = "only-notifier-registration-observed"
        if mdt:
            observed = "mdt-observed-without-covered-get"
    elif q != ok + fail:
        observed = "consumer-call-outcome-pending"
    elif not ok:
        observed = "consumer-calls-failed-no-grant-observed"
    else:
        observed = "consumer-grant-observed"
    reference = ("held-at-last-observed-transition" if held else
                 "last-reference-released" if last else "no-grant-observed")
    return dict(base, observation=observed, reference=reference,
                notifier_registration_seen=bool(n),
                start_attempt_seen=bool(start),
                failed_get_seen=bool(fail),
                first_mdt=OUTCOME[first],
                later_mdt_attempt_seen=mdt > 1,
                correlation="same-counter-snapshot-not-causal-attribution")


def main():
    try:
        result = review(sys.stdin.buffer.read(LIMIT + 1))
    except (ValueError, OSError):
        print('{"error":"invalid-sample"}')
        return 2
    print(json.dumps(result, ensure_ascii=True, sort_keys=True, separators=(",", ":")))
    return 3 if result["observation"].startswith("unusable") else 0


if __name__ == "__main__":
    sys.exit(main())
