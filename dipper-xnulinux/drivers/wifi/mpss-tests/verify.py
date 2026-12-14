"""Offline host tests: no Linux checkout, device, firmware or network required."""
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
import subprocess
import runpy
import os
import sys

HERE = Path(__file__).resolve().parent
PIN = "24008afeb916c5e014367bc8c85fcc5db9d76718bb85ce88003453464f867fcb"
if not __debug__:
    raise RuntimeError("Assertions must be enabled")


def run(*args, env=None):
    proc = subprocess.run(list(args), cwd=HERE, capture_output=True,
                          text=True, timeout=45, env=env, check=False)
    if proc.returncode:
        raise RuntimeError(proc.stderr[-1500:] or "test command failed")
    return proc.stdout, proc.stderr


def main():
    if set(sys.argv[1:]) - {"--arm-syntax", "--sanitizers"}:
        raise SystemExit("usage: verify.py [--arm-syntax] [--sanitizers]")
    patch = (HERE / "0001-dipper-mpss-passive.patch").read_bytes()
    assert sha256(patch).hexdigest() == PIN
    text = patch.decode()
    assert text.count("diff --git ") == 7
    assert not any(line.startswith("-") and not line.startswith("--- ")
                   for line in text.splitlines())
    assert "+\tdefault n" in text
    assert "+\t__ATTR(xnl49_mpss, 0400, xnl49_mpss_attr, NULL)" in text
    print("PASS fixed patch SHA256; 7 additive files, default off, read-only field")
    extract = runpy.run_path(str(HERE / "arm_syntax.py"))["source"]
    review = runpy.run_path(str(HERE / "review.py"))["review"]
    with TemporaryDirectory(prefix="mi8-watch-") as folder:
        out = Path(folder)
        for name in ("xnl49_mpss_watch.h", "xnl49_mpss_watch.c"):
            (out / name).write_text(extract(text, name))
        cc = ["gcc", "-std=gnu89", "-Wall", "-Wextra", "-Werror",
              "-Wdeclaration-after-statement", "-O2", "-pthread",
              "-Itests/mocks", "-I"+str(out)]
        off = str(out / "off")
        run(*cc, "tests/off.c", "-o", off)
        run(off)
        assert "xnl49" not in run("nm", off)[0]
        print("PASS disabled hook: no argument evaluation or observer symbol")
        cc.append("-DCONFIG_XNL49_MPSS_WATCH")
        run(*cc, "-fanalyzer", "-S", str(out/"xnl49_mpss_watch.c"), "-o", str(out/"watch.s"))
        print("PASS GCC -fanalyzer (mock headers)")
        on = str(out / "synthetic")
        run(*cc, "tests/watch_test.c", "-o", on)
        main_out, warnings = run(on)
        assert "PASS total=26" in main_out and not warnings
        for line in main_out.splitlines():
            if line.startswith("PASS "):
                print(line)
        samples = [line[7:].encode() for line in main_out.splitlines() if line.startswith("SAMPLE ")]
        assert len(samples) == 18
        results = [review(sample) for sample in samples]
        assert all(d["wifi"]=="not-tested" and d["transport"]=="not-tested" for d in results)
        assert results[1]["observation"]=="only-notifier-registration-observed"
        assert results[6]["reference"]=="held-at-last-observed-transition"
        assert results[6]["first_mdt"]=="failed-EAGAIN-cause-ambiguous"
        assert results[8]["reference"]=="last-reference-released"
        assert results[9]["observation"].startswith("unusable-")
        assert results[15]["first_mdt"]=="request-returned-success"
        assert results[15]["reference"]=="no-grant-observed"
        print("PASS 18 separate C-to-Python samples; no synthetic Wi-Fi inference")
        if "--sanitizers" in sys.argv:
            instrumented = str(out/"synthetic-sanitized")
            run(*cc,"-fno-omit-frame-pointer","-fsanitize=address,undefined",
                "-fno-sanitize-recover=all","tests/watch_test.c","-o",instrumented)
            env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:halt_on_error=1",
                       UBSAN_OPTIONS="halt_on_error=1")
            so, se = run(instrumented, env=env)
            assert "PASS total=26" in so and not se
            print("PASS AddressSanitizer and UBSan (NOT LeakSanitizer)")
    status = run(sys.executable,"-IB","test_review.py")[1]
    assert "Ran 21 tests" in status and status.strip().endswith("OK")
    print("PASS 21/21 evidence grammar/logic tests")
    if "--arm-syntax" in sys.argv:
        print(run(sys.executable,"-IB","arm_syntax.py")[0].strip())
    print("Scope: synthetic host tests only; no complete kernel build or live request")


if __name__ == "__main__":
    main()
