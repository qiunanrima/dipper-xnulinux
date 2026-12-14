"""Offline regression checks. Reads two neighboring metadata files, no devices."""
import json
from pathlib import Path
import subprocess
import sys
import unittest
import importlib.util

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("check_supply", HERE / "check_supply.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


def raw(data):
    return json.dumps(data, separators=(",", ":")).encode()


def example(name="synthetic"):
    return json.loads((HERE / (name + ".json")).read_text(encoding="utf-8"))


def cli(payload):
    run = subprocess.run(
        [sys.executable, "-IB", str(HERE / "check_supply.py")],
        input=payload, capture_output=True, timeout=5, check=False,
    )
    assert not run.stderr, "unexpected stderr"
    return run.returncode, json.loads(run.stdout)


class SupplyTests(unittest.TestCase):
    def setUp(self):
        self.d = example()
        self.f = self.d["files"]
        self.h = self.d["phdrs"]

    def out(self, **changes):
        return c.parse(raw(dict(self.d, **changes)))

    def names(self):
        return self.out()["required_known_by_header_index_not_load_order"]

    def test_cli_synthetic(self):
        status, out = cli(raw(self.d))
        self.assertEqual((status, out["origin"], out["assessment"]),
                         (0, "synthetic", "inventory-consistent"))
        self.assertIn("wifi", out["not_tested"])

    def test_cli_unknown_real_evidence(self):
        status, out = cli(raw(example("v14-unverified")))
        self.assertEqual((status, out["assessment"], out["conflicts"]), (3, "unresolved", []))
        self.assertIn("program-table-unavailable", out["unknowns"])

    def test_cli_inconsistent(self):
        del self.f["modem.mdt"]
        status, out = cli(raw(self.d))
        self.assertEqual(status, 4)
        self.assertIn("modem.mdt:absent", out["conflicts"])

    def test_cli_private_value_never_echoed(self):
        self.d["forbidden"] = "private-placeholder"
        self.assertEqual(cli(raw(self.d)), (2, {"error": "invalid-metadata"}))

    def test_sparse_original_indices_including_bss_and_zero(self):
        self.assertEqual(self.names(), ["modem.mdt", "mba.mbn", "modem.b02", "modem.b05"])

    def test_three_digit_index(self):
        self.h.extend([self.h[0]] * (100 - len(self.h)))
        self.h.append(self.h[2])
        self.f.update({"modem.mdt": 4096, "modem.b100": 100})
        self.assertEqual(self.names()[-1], "modem.b100")
        self.assertEqual(self.out()["assessment"], "inventory-consistent")

    def test_max_index(self):
        self.h.extend([self.h[0]] * (255 - len(self.h)))
        self.h.append(self.h[2])
        self.f.update({"modem.mdt": 9000, "modem.b255": 100})
        self.assertEqual(self.names()[-1], "modem.b255")
        self.assertEqual(self.out()["assessment"], "inventory-consistent")

    def test_hash_file_does_not_fill_gap(self):
        self.f["modem.b01"] = self.f.pop("modem.b02")
        self.assertIn("modem.b02:absent", self.out()["conflicts"])
        self.assertIn("unmatched-split-file-not-counted", self.out()["advisories"])

    def test_merged_is_not_mdt(self):
        self.f["modem.mbn"] = self.f.pop("modem.mdt")
        self.assertIn("modem.mdt:absent", self.out()["conflicts"])
        self.assertIn("merged-mainline-file-does-not-replace-modem.mdt", self.out()["advisories"])

    def test_legacy_name_not_accepted(self):
        self.f["mba.b00"] = self.f.pop("mba.mbn")
        self.assertIn("mba.mbn:absent", self.out()["conflicts"])
        self.assertIn("legacy-mba-name-does-not-match-v14", self.out()["advisories"])

    def test_mba_bound(self):
        self.f["mba.mbn"] = 1 << 20
        self.assertEqual(self.out()["assessment"], "inventory-consistent")
        self.f["mba.mbn"] += 1
        self.assertIn("mba.mbn:above-1MiB", self.out()["conflicts"])

    def test_table_size_lower_bound(self):
        self.f["modem.mdt"] = 52 + 32 * len(self.h)
        self.assertEqual(self.out()["assessment"], "inventory-consistent")
        self.f["modem.mdt"] -= 1
        self.assertIn("modem.mdt:too-short-for-elf32-table", self.out()["conflicts"])

    def test_empty_file(self):
        self.f["mba.mbn"] = 0
        self.assertIn("mba.mbn:empty", self.out()["conflicts"])

    def test_exact_size(self):
        for size in (99, 101):
            self.f["modem.b02"] = size
            self.assertIn("modem.b02:wrong-length", self.out()["conflicts"])

    def test_file_larger_than_memory(self):
        self.h[2]["mem"] = 99
        self.assertIn("header-2:file-exceeds-memory", self.out()["conflicts"])

    def test_empty_table(self):
        self.assertIn("empty-program-table", self.out(phdrs=[])["conflicts"])

    def test_no_load(self):
        self.assertIn("no-loadable-memory", self.out(phdrs=self.h[:2])["conflicts"])

    def test_bss_only_cannot_pass(self):
        self.assertEqual(self.out(phdrs=self.h[3:5])["assessment"], "unresolved")

    def test_unknown_table(self):
        self.assertEqual(self.out(phdrs=None)["assessment"], "unresolved")

    def test_partial_inventory_is_not_absence(self):
        self.f.pop("mba.mbn")
        out = self.out(inventory_complete=False)
        self.assertFalse(out["conflicts"])
        self.assertIn("mba.mbn:not-in-sample", out["unknowns"])

    def test_complete_but_no_provider(self):
        self.assertIn("provider-missing", self.out(route="not-provided")["conflicts"])
        self.assertIn("provider-too-late", self.out(on_time="no")["conflicts"])

    def test_boot_owner_distinct_from_files(self):
        self.assertIn("owner-not-held", self.out(owner_ref="released")["conflicts"])
        self.assertEqual(self.out(owner_ref="unobserved")["assessment"], "unresolved")

    def test_uevent_requires_responder(self):
        for state in ("off", "no-responder"):
            out = self.out(route="uevent-helper", fallback=state)
            self.assertIn("helper-route-unavailable", out["conflicts"])
        self.assertEqual(self.out(route="uevent-helper", fallback="responsive")["assessment"],
                         "inventory-consistent")

    def test_optional_missing_is_not_mandatory(self):
        out = self.out(fallback="no-responder")
        self.assertEqual(out["assessment"], "inventory-consistent")
        self.assertIn("optional-miss-may-wait-for-fallback", out["advisories"])

    def test_optional_policy_not_interpreted(self):
        self.f["msadp"] = 5
        self.assertIn("optional-policy-not-evaluated", self.out()["advisories"])

    def test_secondary_candidates_separate(self):
        self.f["wlanmdsp.mbn"] = 45
        self.f["modemr.jsn"] = 0
        out = self.out()
        self.assertEqual(out["secondary_candidates_only"], {
            "wlanmdsp.mbn": "listed", "modemr.jsn": "empty", "modemuw.jsn": "not-listed"})
        self.assertNotIn("wlanmdsp.mbn", self.names())

    def test_unknown_lifecycle_never_passes(self):
        for field in ("source", "owner_ref", "on_time", "route", "fallback"):
            self.assertEqual(self.out(**{field: "unknown"})["assessment"], "unresolved")

    def test_strict_numbers(self):
        for value in (-1, True, False, 1 << 32, None, "1", 1.0, float("inf"), float("nan")):
            self.f["mba.mbn"] = value
            with self.assertRaises(ValueError):
                self.out()

    def test_strict_program_table(self):
        for rows in ([{"type":"LOAD"}], self.h*43, [None], 1,
                     [dict(self.h[0], kind="bad")], [dict(self.h[0], mem=True)]):
            with self.assertRaises(ValueError):
                self.out(phdrs=rows)

    def test_no_unexpected_filenames(self):
        for key in ("../modem.mdt", "modem.b002", "modem.b2", "modem.b256", "modem.b٠٢",
                    "modem.b02\n", "/device", "modem.txt", "modem/other"):
            with self.assertRaises(ValueError):
                self.out(files={key:1})

    def test_duplicate_keys_and_syntax(self):
        for item in (b'{"files":{},"files":{}}', b'{"a":{"x":1,"x":2}}',
                     b"\xff", b"{", b"null", b"[]", b"{}{}", b""):
            with self.assertRaises(ValueError):
                c.parse(item)

    def test_unsupported_metadata(self):
        for extra in ({"schema":"other"}, {"origin":"phone-verified"}, {"file_path":"x"},
                      {"inventory_complete":1}, {"fields":[]}, {"route":"any"}):
            with self.assertRaises(ValueError):
                self.out(**extra)

    def test_byte_limit(self):
        payload = raw(self.d).ljust(c.LIMIT)
        self.assertEqual(c.parse(payload)["assessment"], "inventory-consistent")
        self.assertEqual(cli(payload+b" "), (2, {"error":"invalid-metadata"}))

    def test_nested_data_bounded(self):
        self.assertEqual(cli(b"["*2500+b"]"*2500), (2, {"error":"invalid-metadata"}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
