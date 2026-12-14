#!/bin/sh
# Requires pinned Lineage Dipper source and an aarch64 GNU cross compiler.
set -eu
: "${KERNEL_SOURCE:?Set to the exact Dipper 4.9 tree}"
: "${CC:?Set the absolute path to aarch64-linux-gcc}"
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
mkdir -p "$here/kinclude/asm"
# Kernel 4.9 uses these standard generic UAPI files on arm64.
for h in types ioctl stat posix_types errno; do
    printf '#include <asm-generic/%s.h>\n' "$h" >"$here/kinclude/asm/$h.h"
done
cd "$here"
"$CC" -static -Os -ffreestanding -fno-builtin -fno-stack-protector \
    -nostdlib -s -Wall -Wextra -Werror -D__EXPORTED_HEADERS__ \
    -Ikinclude -I"$KERNEL_SOURCE/include/uapi/drm" \
    -I"$KERNEL_SOURCE/arch/arm64/include/uapi" \
    -I"$KERNEL_SOURCE/include/uapi" -idirafter "$KERNEL_SOURCE/include" \
    xnl-display-bare.c -o xnl-display-smoke
sha256sum xnl-display-smoke xnl-display-bare.c
