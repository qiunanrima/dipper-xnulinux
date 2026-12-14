#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Reproduce locally. No install, boot, packaging for recovery, USB or phone access.
set -euo pipefail
umask 077
: "${INPUTS:?Absolute directory of the 12 named source inputs}"
: "${DIPPER_TAR:?Pinned Lineage source archive}"
: "${C29_ZIP:?C29 ZIP}"
: "${C30S_ZIP:?C30S ZIP}"
: "${TOOLS:?Isolated, locally verified toolchain root}"
: "${OUT:?New build directory only}"
here=$(dirname "$(realpath "$0")")
b=$(realpath -m "$OUT")
t=$(realpath "$TOOLS")
[[ ! -e $b && ! -L $b && "$b" != *" "* ]] || { echo 'Need a new path without spaces' >&2; exit 2; }
for cmd in python3 git make gzip tar bc sha256sum sqv; do command -v "$cmd" >/dev/null; done
mkdir -m700 "$b"
o="$b/out"
k="$b/linux"
mkdir -m700 "$o" "$k" "$b/proof"
export PATH="$t/llvm/usr/lib/llvm-19/bin:$t/gcc-7.5.0-nolibc/aarch64-linux/bin:$t/gcc-7.5.0-nolibc/arm-linux-gnueabi/bin:$PATH"
export LD_LIBRARY_PATH="$t/llvm/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
. "$here/make33.sh"
. "$here/stages33.sh"
python3 -IB "$here/tools33.py" "$t" --compare "$here/toolchain.json"
printf '%s  %s\n' fe138f99d9a9f9a9419ba72bf1e733f07574f2bf084688a4251e650cdedd5dca "$DIPPER_TAR" | sha256sum -c -
tar --no-same-owner --no-same-permissions -xzf "$DIPPER_TAR" --strip-components=1 -C "$k"
c="$k/arch/arm64/configs/vendor/xiaomi"
(cd "$o"; sh "$k/scripts/kconfig/merge_config.sh" -m "$c/mi845_defconfig" "$c/dipper.config" > cfg.log)
mkllvm olddefconfig
(cd "$o"; echo '27b2a44c9a9309b89ec2bb7757dba44f860e50738ba12e245db4017b1668249a  .config' | sha256sum -c -)
cp "$o/.config" "$b/proof/stock.config"
mkllvm prepare scripts
mkllvm dtbs
hash_dts stock
python3 -IB "$here/dt33.py" "$b" "$o" --stock
make_image stock
capture stock
join33
make_image default
capture default
enable33
strict33
mkimg drivers/dipper_fki49/
make_image on
capture on
python3 -IB "$here/layout33.py" "$b/check" "$o" "$b/proof/layout.json"
hash_dts on
python3 -IB "$here/dt33.py" "$b" "$o"
python3 -IB "$here/guards33.py" "$k" "$b/check/scripts/kconfig/conf" "$b" "$o" "$b/proof/guards.json"
mkdir -m700 "$b/offline-review"
cp "$o/arch/arm64/boot/Image.gz-dtb" "$b/offline-review/diagnostic.kernel-only"
return33
python3 -IB "$here/seal33.py" "$b" "$b/proof/result.json"
python3 -IB "$here/audit33.py" "$b/proof/result.json"
