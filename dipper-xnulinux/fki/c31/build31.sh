#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Reproduction on a fresh ARM64 Linux QEMU tree only.
set -eu
umask 077
src=$(cd "$(dirname "$0")" && pwd -P)
for name in "$C25_ZIP" "$C29_ZIP" "$INPUTS" "$DIPPER_TAR" "$OUT"; do
    case "$name" in /*) ;; *) echo "absolute paths required"; exit 1;; esac
    case "$name" in *[[:space:]]*) echo "paths without spaces required"; exit 1;; esac
done
test ! -e "$OUT"; test ! -L "$OUT"
mkdir -m700 "$OUT"
root=$(cd "$OUT" && pwd -P)
touch "$root/.fresh31"
python3 -IB "$src/seal31.py" "$C25_ZIP" "$C29_ZIP" "$root/sealed" "$INPUTS"
export OUT="$root/run" INPUTS="$root/sealed/inputs"
sh "$root/sealed/c29/build29.sh"
sh "$src/fold31.sh" "$root"
python3 -IB "$src/recheck31.py" "$root"
python3 -IB "$src/check31.py" "$C25_ZIP" "$C29_ZIP" "$root/proof31/result.json"
