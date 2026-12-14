"""Offline, generated sysfs fixtures only. Python 3.9+ and sh (or BusyBox)."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SOURCE = (HERE / "irq-window.sh").read_text(encoding="ascii")
ROOT = "IRQ_ROOT=/sys/kernel/irq"
DELAY = 'pause() { /bin/busybox sleep "$1"; }'
SH = os.environ.get("DIPPER_TEST_SH") or shutil.which("sh")
if not SH:
    raise RuntimeError("Use sh from Git for Windows, POSIX sh, or set DIPPER_TEST_SH")
SHELL = [SH, "sh"] if Path(SH).stem.lower() == "busybox" else [SH]
DEFAULT = "0,1,2,3,4,5,6,7"
MORE = "0,1,2,3,4,5,6,8"


class Windows(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        for s in range(3):
            self.row(s, 77, "fts", MORE if s == 2 else DEFAULT)
            self.row(s, 78, "volume_up")
            self.row(s, 79, "qpnp_resin_status")
            self.row(s, 80, "qpnp_kpdpwr_status")
            self.row(s, 81, "other_fts,nonpublic-canary")
            self.row(s, 82, "qpnp_resin_bark")

    def row(self, stage, number, actions, counts=DEFAULT):
        d = self.base / f"s{stage}" / str(number)
        d.mkdir(exist_ok=True, parents=True)
        (d / "actions").write_bytes((actions + "\n").encode("ascii"))
        (d / "per_cpu_count").write_bytes((counts + "\n").encode("ascii"))

    def snapshot(self):
        return {p.relative_to(self.base): p.read_bytes() if p.is_file() else None
                for p in self.base.rglob("*")}

    def run_case(self, code, expected, *args, timer_fail=False):
        self.assertEqual(SOURCE.count(ROOT), 1)
        self.assertEqual(SOURCE.count(DELAY), 1)
        timer = ("pause() { return 1; }" if timer_fail else
                 'pause() { case "$1" in 2) IRQ_ROOT=./s1;; 5) IRQ_ROOT=./s2;; *) return 1;; esac; }')
        source = SOURCE.replace(ROOT, "IRQ_ROOT=./s0").replace(DELAY, timer)
        self.assertNotIn("/sys/", source)
        self.assertNotIn("/bin/busybox", source)
        self.assertNotIn("/dev/input", source)
        self.assertNotIn("/proc/", source)
        before = self.snapshot()
        env = {k: v for k, v in os.environ.items() if k.upper() in
               {"SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP", "PATH", "LANG"}}
        r = subprocess.run([*SHELL, "-s", "--", *args], cwd=self.base,
                           input=source.encode("ascii"), capture_output=True,
                           env=env, timeout=8, check=False)
        self.assertEqual(self.snapshot(), before, "fixture was modified")
        self.assertEqual(r.stderr, b"")
        out = r.stdout.decode("ascii")
        self.assertEqual((r.returncode, expected in out), (code, True), out)
        for marker in ("nonpublic-canary", DEFAULT, MORE, "qpnp_", "/dev/", "/sys/"):
            self.assertNotIn(marker, out)
        return out

    def test_list_by_default_no_sampling(self):
        (self.base / "s0/77/per_cpu_count").unlink()
        out = self.run_case(0, "status=metadata-only", timer_fail=True)
        for name in ("touch", "volume-up", "volume-down", "power"):
            self.assertIn(f"target={name} action=unique", out)
        self.assertNotIn("stage=", out)

    def test_touch_one_irq(self):
        self.run_case(0, "target=touch status=irq-advanced evidence=irq-only", "touch")

    def test_keys_separate_from_touch(self):
        self.row(2, 78, "volume_up", MORE)
        self.run_case(0, "target=volume-up status=irq-advanced", "volume-up")
        self.run_case(1, "target=volume-down status=no-irq-change", "volume-down")
        self.row(2, 79, "qpnp_resin_status", MORE)
        self.run_case(0, "target=volume-down status=irq-advanced", "volume-down")

    def test_baseline_activity_stops_before_cue(self):
        self.row(1, 77, "fts", MORE)
        out = self.run_case(2, "reason=baseline-active", "touch")
        self.assertNotIn("stage=single-test", out)

    def test_ambiguous_and_shared_fail_closed(self):
        self.row(2, 83, "fts")
        self.run_case(2, "reason=ambiguous", "touch")
        self.row(0, 77, "other,fts")
        self.run_case(2, "reason=shared", "touch")

    def test_unrelated_similar_irq_names_do_not_match(self):
        self.row(0, 77, "fts_debug")
        self.run_case(2, "reason=not-visible", "touch")

    def test_binding_moves(self):
        self.row(2, 77, "different")
        self.row(2, 84, "fts", MORE)
        self.run_case(2, "reason=irq-changed", "touch")

    def test_counter_resets_even_if_total_grows(self):
        self.row(2, 77, "fts", "0,0,200,3,4,5,6,7")
        self.run_case(2, "reason=counter-reset", "touch")

    def test_cpu_layout(self):
        self.row(1, 77, "fts", "1,2,3,4")
        self.run_case(2, "reason=cpu-layout", "touch")

    def test_uint32_bounds(self):
        self.row(2, 77, "fts", "0,1,2,3,4,5,6,4294967295")
        self.run_case(0, "status=irq-advanced", "touch")
        for invalid in ("4294967296", "12345678901", "-1", "007", "1+2", " ", "", "x"):
            with self.subTest(invalid=invalid):
                self.row(2, 77, "fts", "0,1,2,3,4,5,6," + invalid)
                self.run_case(2, "reason=malformed", "touch")

    def test_unreadable_and_missing_sysfs(self):
        (self.base / "s0/77/per_cpu_count").unlink()
        self.run_case(2, "reason=unreadable", "touch")
        (self.base / "s0").rename(self.base / "gone")
        self.run_case(2, "status=sysfs-unavailable", "list")

    def test_timer_and_invalid_modes(self):
        self.run_case(2, "reason=timer-unavailable", "touch", timer_fail=True)
        self.run_case(64, "usage:", "power")
        self.run_case(64, "usage:", "touch", "volume-up")
        self.run_case(64, "usage:", "nonpublic-canary")


if __name__ == "__main__":
    unittest.main(verbosity=2)
