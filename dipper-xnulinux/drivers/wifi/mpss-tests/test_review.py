"""Tests of redacted evidence grammar. Input is never read from hardware."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("review", here / "review.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)


def snap(**changes):
    fields = dict.fromkeys(r.FIELDS, 0)
    fields.update(changes)
    return ("mi8w1" + "".join(" %s=%s" % p for p in fields.items())).encode()


def cli(data):
    result = subprocess.run([sys.executable, "-IB", str(here / "review.py")],
                            input=data, capture_output=True, timeout=8, check=False)
    assert not result.stderr
    return result.returncode, json.loads(result.stdout)


class ReviewTests(unittest.TestCase):
    def test_notifier_only(self):
        out = r.review(snap(notify=2))
        self.assertEqual(out["observation"], "only-notifier-registration-observed")
        self.assertEqual(out["reference"], "no-grant-observed")

    def test_no_observations(self):
        self.assertEqual(r.review(snap())["observation"], "no-consumer-call-observed")

    def test_pending_before_mdt(self):
        d = r.review(snap(req=1, start=1))
        self.assertEqual(d["first_mdt"], "not-observed")
        self.assertEqual(d["observation"], "consumer-call-outcome-pending")

    def test_get_fail_without_start(self):
        d = r.review(snap(req=1, fail=1))
        self.assertFalse(d["start_attempt_seen"])
        self.assertEqual(d["first_mdt"], "not-observed")

    def test_owner_held(self):
        s = snap(req=2, start=1, ok=2, held=1, mdt=1, first=2)
        d = r.review(s)
        self.assertEqual(d["reference"], "held-at-last-observed-transition")
        self.assertEqual(d["wifi"], "not-tested")

    def test_last_release(self):
        d = r.review(snap(req=2, start=1, ok=2, last=1))
        self.assertEqual(d["reference"], "last-reference-released")
        self.assertEqual(d["first_mdt"], "not-observed")

    def test_mdt_without_get(self):
        d = r.review(snap(mdt=1, first=1, notify=1))
        self.assertEqual(d["observation"], "mdt-observed-without-covered-get")
        self.assertEqual(d["first_mdt"], "pending")

    def test_retry_after_earlier_failure(self):
        d = r.review(snap(req=2, start=2, ok=1, fail=1, held=1, mdt=2, first=3))
        self.assertTrue(d["later_mdt_attempt_seen"])
        self.assertEqual(d["first_mdt"], "failed-ENOENT")
        self.assertTrue(d["failed_get_seen"])

    def test_eagain_is_not_timeout(self):
        d = r.review(snap(req=1, start=1, fail=1, mdt=1, first=4))
        self.assertEqual(d["first_mdt"], "failed-EAGAIN-cause-ambiguous")

    def test_supply_not_boot(self):
        d = r.review(snap(req=1, start=1, fail=1, mdt=1, first=2))
        self.assertEqual(d["first_mdt"], "request-returned-success")
        self.assertEqual(d["reference"], "no-grant-observed")
        self.assertEqual(d["transport"], "not-tested")

    def test_invalid_lifetime_ignores_old_success(self):
        s = snap(req=1, start=1, ok=1, held=1, mdt=1, first=2, invalid=1)
        code, d = cli(s)
        self.assertEqual((code, d["reference"], d["first_mdt"]), (3, "unknown", "unknown"))

    def test_no_cross_sample_merging(self):
        for sep in (b"\n", b"\r", b" ", b"\0"):
            with self.assertRaises(ValueError):
                r.review(snap()+sep+snap(notify=1))

    def test_reject_impossible_counts(self):
        bad = (dict(notify=65536), dict(req=1,start=2), dict(ok=1), dict(req=1,ok=1,fail=1),
               dict(req=1,start=1,ok=1), dict(last=1), dict(held=1), dict(held=2),
               dict(mdt=0,first=1), dict(mdt=1), dict(mdt=1, first=7), dict(invalid=2),
               dict(req=1, ok=1, start=1, held=1, last=1))
        for data in bad:
            with self.assertRaises(ValueError):
                r.review(snap(**data))

    def test_invalid_strings_not_echoed(self):
        sample = snap()+b" unknown=private-placeholder"
        self.assertEqual(cli(sample), (2, {"error":"invalid-sample"}))

    def test_reject_non_ascii_oversize_and_raw_logs(self):
        for value in (b"\xff", b"", b"x"*193, b"prefix "+snap(), snap()+b"\n\n",
                      b"modem: Failed to locate modem.mdt(rc:-4096)",
                      b"debugging: __subsystem_get: other", snap(notify="01")):
            with self.assertRaises(ValueError):
                r.review(value)

    def test_v14_raw_attempt_is_not_grant(self):
        d = r.review(b"debugging: __subsystem_get: modem")
        self.assertEqual(d["observation"], "consumer-api-entered-only")
        self.assertEqual(d["reference"], "unknown")

    def test_v14_empty_evidence(self):
        d = r.review(b"v14:offlining-zero")
        self.assertEqual(d["observation"], "no-covered-evidence")
        self.assertEqual(d["first_mdt"], "unknown")

    def test_v14_failed_lookup_not_first(self):
        for rc, label in ((2, "failed-ENOENT"), (11, "failed-EAGAIN-cause-ambiguous"),
                          (110, "failed-ETIMEDOUT"), (5,"failed-other")):
            d = r.review(("modem: Failed to locate modem.mdt(rc:-%d)" % rc).encode())
            self.assertEqual((d["observation"], d["first_mdt"]), (label, "unknown"))

    def test_v14_pil_event_not_full_boot(self):
        d = r.review(b"event_name=before_init_image fw_name=modem")
        self.assertEqual(d["observation"], "passed-early-metadata-checks")
        self.assertEqual((d["first_mdt"], d["reference"]), ("unknown","unknown"))

    def test_v14_reset_not_online(self):
        d = r.review(b"modem: Brought out of reset")
        self.assertEqual(d["observation"], "reset-reported-only")
        self.assertEqual(d["wifi"], "not-tested")

    def test_cli_trailing_crlf(self):
        code, d = cli(snap()+b"\r\n")
        self.assertEqual((code, d["wifi"]), (0, "not-tested"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
