#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
umask 077
src=$(cd "$(dirname "$0")" && pwd -P)
ref=$(cd "$1" && pwd -P)
(
cd "$ref"
sha256sum -c <<'HASHES'
c9e59195d2857901676de96f8056a25cc26f3ac1265afe425e08535e794875fc  upstream_fki.h
7b8cd746a04cbaf5c034308781857e43548bc564669903c7736e6cfc9ec605a1  linux64_abi.h
82cce475f312f5fc85aae11a5853e1ed8202e53efc4e299c44e36a68de2c6ef9  fki_common.c
600b66907b86f8aef1b823cc8b53bca7115dbefd6295ca7dd983b02d1a1f85a8  XnuDisk.cpp
2c28f1d7196de2166f8aa9fcd53d66f101ca588a73ad87549c5cfcf96bf36b54  xnu_main.c
HASHES
)
mkdir -m700 "$2"
cd "$2"
set -- -std=gnu11 -Wall -Wextra -Werror -Wconversion -Wshadow -Wstrict-prototypes -DD49_PIN_ABI -I"$ref" "$src/d49.c" "$src/d49_fd.c" "$src/test.c"
gcc -O2 "$@" -o native
./native
gcc -O1 -fno-omit-frame-pointer -fno-pie -no-pie -fsanitize=address,undefined -fno-sanitize-recover=all "$@" -o sanitized
ASAN_OPTIONS=detect_leaks=0 ./sanitized
gcc -fanalyzer -O0 -Wall -Werror -DD49_PIN_ABI -I"$ref" -c "$src/d49.c" "$src/d49_fd.c"
aarch64-linux-gnu-gcc ${CROSS_FLAGS:-} -O2 -static "$@" -o arm64
qemu-aarch64 ./arm64
