#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Independent 16K/VA47 bootstrap compatibility build. No device I/O.
set -euo pipefail
[[ $# -eq 4 ]] || { echo "usage: $0 GPS_FIXED_SOURCE EXACT_VA47_GPS_CONFIG NEW_SOURCE NEW_OUT" >&2; exit 2; }
: "${CROSS_COMPILE:?Set the ARM64 GNU auxiliary tool prefix}"
: "${CROSS_COMPILE_ARM32:?Set the ARM32 GNU auxiliary tool prefix}"
base="$(realpath "$1")"
cfg="$(realpath "$2")"
src="$(realpath -m "$3")"
out="$(realpath -m "$4")"
here="$(dirname "$(realpath "$0")")"
[[ ! -e "$src" && ! -e "$out" && "$src" != "$out" ]]
case "$src/" in "$base/"*) echo "source must be independent" >&2; exit 2 ;; esac
case "$out/" in "$base/"*|"$src/"*) echo "output must be independent" >&2; exit 2 ;; esac
grep -qxE 'SUBLEVEL[[:space:]]*=[[:space:]]*337' "$base/Makefile"
grep -Fxq 'config XNL49_HOST_PROBE' "$base/drivers/xnl49/Kconfig"
test "$(sha256sum "$base/drivers/gps/bcm_gps_spi.c" | cut -d' ' -f1)" = e50dec6898f4ec2313a8d63deb918b99fc5ff1b933e16d0f5e10607bee598c9e
test "$(sha256sum "$cfg" | cut -d' ' -f1)" = 2b1c9849c3f2939284b416a3bfbef9e12d15f955bb117f8094b0c4b00565fed3
p="$here/lineage-16k-bootstrap.patch"
test "$(sha256sum "$p" | cut -d' ' -f1)" = a439dbc77732f35745f3d766fe65f4daf5501936e5e27017b4795989e0f62114
for exe in git make clang ld.lld llvm-nm bc python3; do command -v "$exe" >/dev/null; done
(cd "$base"; git apply --check "$p")
mkdir "$src" "$out"
cp -a --reflink=auto "$base/." "$src/"
(cd "$src"; git apply "$p"; git apply --reverse --check "$p")
cp "$cfg" "$out/.config"
hostflags='-Wall -Wmissing-prototypes -Wstrict-prototypes -O2 -fomit-frame-pointer -std=gnu89 -fcommon'
kmake=(make -C "$src" O="$out" ARCH=arm64 HOSTCFLAGS="$hostflags" LLVM=1 LLVM_IAS=1
       CLANG_TRIPLE=aarch64-linux-gnu- CLANG_TRIPLE_ARM32=arm-linux-gnueabi-
       CROSS_COMPILE="$CROSS_COMPILE" CROSS_COMPILE_ARM32="$CROSS_COMPILE_ARM32")
"${kmake[@]}" olddefconfig 2>&1 | tee "$out/configuration.log"
cmp "$cfg" "$out/.config"
"${kmake[@]}" -j"${JOBS:-9}" Image.gz-dtb 2>&1 | tee "$out/build.log"
sha256sum "$out/arch/arm64/boot/Image.gz-dtb"
python3 "$here/audit-bootstrap-map.py" --new "$out/System.map"
