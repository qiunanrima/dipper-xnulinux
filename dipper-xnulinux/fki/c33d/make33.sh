# SPDX-License-Identifier: GPL-2.0-only
# Source from build33.sh on a fresh isolated target only
export LC_ALL=C KBUILD_BUILD_TIMESTAMP='2026-01-01 00:00:00 +0000' KBUILD_BUILD_VERSION=1 KBUILD_BUILD_USER=review KBUILD_BUILD_HOST=local HOME="$o" TMPDIR="$o"
hostflags='-Wall -Wmissing-prototypes -Wstrict-prototypes -O2 -fomit-frame-pointer -std=gnu89 -fcommon'
mkllvm() {
    make -s -j"${JOBS:-5}" -C "$k" O="$o" ARCH=arm64 HOSTCFLAGS="$hostflags" \
        LLVM=1 LLVM_IAS=1 CLANG_TRIPLE=aarch64-linux-gnu- CLANG_TRIPLE_ARM32=arm-linux-gnueabi- \
        CROSS_COMPILE=aarch64-linux- CROSS_COMPILE_ARM32=arm-linux-gnueabi- "$@"
}
mkimg() { mkllvm KCFLAGS=-g0 KAFLAGS=-g0 "$@"; }
make_image() {
    mkimg Image.gz-dtb > "$o/clang-$1.log" 2>&1 || {
        echo "failed: local log clang-$1.log" >&2
        tail -n20 "$o/clang-$1.log" >&2; return 1
    }
}
capture() { python3 -IB "$here/record33.py" "$b" "$o" "$1"; }
hash_dts() {
   (cd "$o/arch/arm64/boot/dts/qcom"; sha256sum ./*.dtb | sed 's|  \./|  |' | LC_ALL=C sort -k2 > "$b/proof/$1.dtbs")
   test "$(wc -l < "$b/proof/$1.dtbs")" = 24
   test "$(grep -c '  dipper-' "$b/proof/$1.dtbs")" = 12
}
