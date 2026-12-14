#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Only private regular-file fixtures. No real DSI device or system paths.
set -euo pipefail
umask 077
here=$(dirname "$(realpath "$0")")
: "${OUT:?new scratch path}"
b=$(realpath -m "$OUT")
[[ ! -e "$b" && ! -L "$b" ]] || exit 2
mkdir -m700 "$b"
cd "$b"
ccflags=(-std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -fstack-protector-strong)
wrap=(-Wl,--wrap=read,--wrap=openat,--wrap=close,--wrap=fstat)
src=("$here/c34k.c" "$here/test34.c")
arm=("${A64_CC:-aarch64-linux-gnu-gcc}")
if [[ -n "${A64_SYSROOT:-}" ]]; then arm+=("--sysroot=$A64_SYSROOT"); fi
gcc "${ccflags[@]}" -fanalyzer -c "$here/c34k.c" -o host.o
gcc "${ccflags[@]}" "${src[@]}" "${wrap[@]}" -o native
gcc "${ccflags[@]}" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer \
    -fno-pie -no-pie "${src[@]}" "${wrap[@]}" -o sanitized
"${arm[@]}" "${ccflags[@]}" -c "$here/c34k.c" -o arm64.o
"${arm[@]}" "${ccflags[@]}" -static "${src[@]}" "${wrap[@]}" -o arm64
./native > native.result
# LeakSanitizer unavailable here; FD accounting below is separate.
ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 ./sanitized > sanitized.result
qemu-aarch64 ./arm64 > arm64.result
cmp native.result sanitized.result
cmp native.result arm64.result
cat native.result
aarch64-linux-gnu-nm -u arm64.o
gcc "${ccflags[@]}" "$here/c34k.c" "$here/reader34.c" -o cli-native
"${arm[@]}" "${ccflags[@]}" -static "$here/c34k.c" "$here/reader34.c" -o cli-arm64
python3 -IB "$here/cross34.py" > cross.json
cat cross.json
