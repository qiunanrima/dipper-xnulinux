#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Target: pinned independent Linux experiment. No boot packaging, no device I/O.
set -euo pipefail
[[ $# -eq 4 && ( "$1" == slim-v1 || "$1" == no-android-v1 ) ]] || {
  echo "usage: $0 {slim-v1|no-android-v1} STAGED_LINEAGE_SRC PROBE_ONLY_CONFIG NEW_OUT" >&2
  exit 2
}
: "${CROSS_COMPILE:?Set ARM64 GNU auxiliary tool prefix}"
: "${CROSS_COMPILE_ARM32:?Set ARM32 GNU auxiliary tool prefix (compat vDSO)}"
variant=$1
src=$(realpath "$2")
seed=$(realpath "$3")
out=$(realpath -m "$4")
here=$(dirname "$(realpath "$0")")
[[ ! -e "$out" ]] || { echo "output already exists: $out" >&2; exit 2; }
case "$out/" in "$src/"*) echo "use an out-of-tree output" >&2; exit 2 ;; esac
for tool in make clang ld.lld llvm-nm bc python3; do command -v "$tool" >/dev/null; done
grep -qxE 'SUBLEVEL[[:space:]]*=[[:space:]]*337' "$src/Makefile"
grep -Fxq 'config XNL49_HOST_PROBE' "$src/drivers/xnl49/Kconfig"
[[ $(sha256sum "$seed" | cut -d' ' -f1) == 52fe59b91f15009e10ac9f2018aadaf6124ff442caa6b59b927e79e6addccd60 ]] ||
  { echo 'probe-only config is not the pinned Dipper baseline' >&2; exit 2; }
mkdir -p "$out"
cp "$seed" "$out/.config"
disable=(MEDIA_DIGITAL_TV_SUPPORT USB_CONFIGFS_MASS_STORAGE USB_CONFIGFS_F_MTP
         USB_CONFIGFS_F_PTP USB_CONFIGFS_F_ACC USB_CONFIGFS_F_AUDIO_SRC
         USB_CONFIGFS_F_MIDI USB_CONFIGFS_F_HID)
if [[ "$variant" == no-android-v1 ]]; then
  disable+=(ANDROID_BINDER_IPC ASHMEM SDCARD_FS UID_SYS_STATS CPU_FREQ_TIMES PROC_UID PPPOLAC PPPOPNS)
fi
opts=()
for symbol in "${disable[@]}"; do opts+=(--disable "$symbol"); done
"$src/scripts/config" --file "$out/.config" "${opts[@]}"
hostflags='-Wall -Wmissing-prototypes -Wstrict-prototypes -O2 -fomit-frame-pointer -std=gnu89 -fcommon'
kmake=(make -C "$src" O="$out" ARCH=arm64 HOSTCFLAGS="$hostflags" LLVM=1 LLVM_IAS=1
       CLANG_TRIPLE=aarch64-linux-gnu- CLANG_TRIPLE_ARM32=arm-linux-gnueabi-
       CROSS_COMPILE="$CROSS_COMPILE" CROSS_COMPILE_ARM32="$CROSS_COMPILE_ARM32")
"${kmake[@]}" olddefconfig 2>&1 | tee "$out/configuration.log"
python3 "$here/audit-lineage-host-slim.py" "$variant" "$seed" "$out/.config" | tee "$out/config-audit.json"
diff -u --label probe-only --label "$variant" "$seed" "$out/.config" > "$out/config.diff" || [[ $? == 1 ]]
[[ ${CONFIG_ONLY:-0} != 1 ]] || exit 0
"${kmake[@]}" -j"${JOBS:-4}" Image.gz-dtb 2>&1 | tee "$out/build.log"
sha256sum "$out/arch/arm64/boot/Image.gz-dtb"
