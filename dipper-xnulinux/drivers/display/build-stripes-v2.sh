#!/bin/sh
set -eu
: "${KERNEL_SOURCE:?Set to the pinned Dipper Linux source directory}"
: "${CC:?Set the executable path for the AArch64 GNU cross compiler}"
cd "$(dirname "$0")"
mkdir -p v2-kinclude/asm
for h in types ioctl stat posix_types errno; do
    printf '#include <asm-generic/%s.h>\n' "$h" >"v2-kinclude/asm/$h.h"
done
"$CC" -static -Os -ffreestanding -fno-builtin -fno-stack-protector \
    -nostdlib -s -Wall -Wextra -Werror -D__EXPORTED_HEADERS__ \
    -Iv2-kinclude -I"$KERNEL_SOURCE/include/uapi/drm" \
    -I"$KERNEL_SOURCE/arch/arm64/include/uapi" \
    -I"$KERNEL_SOURCE/include/uapi" -idirafter "$KERNEL_SOURCE/include" \
    xnl-display-stripes-v2.c -o xnl-display-stripes-v2
