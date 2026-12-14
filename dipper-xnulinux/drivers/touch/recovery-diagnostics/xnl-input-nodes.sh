#!/bin/ash
# SPDX-License-Identifier: MIT
# Opt-in only for the Dipper RAM debug init. Never read evdev or update firmware.
# No arguments: inspect sysfs names/dev numbers; do not create anything.
B=/bin/busybox
SYS=/sys/class/input
OUT=/dev/input
publish=0
case $#:$1 in
    0:) ;;
    1:--publish-ramdisk) publish=1 ;;
    *) exit 64 ;;
esac
fail() { printf 'dipper.input.v1 status=%s\n' "$1"; exit "$2"; }
if [ "$publish" = 1 ]; then
    [ -f /xnl-init ] && [ -x /xnl-return-service ] &&
        [ "$("$B" id -u)" = 0 ] && [ "$("$B" id -g)" = 0 ] &&
        [ -d /dev ] && [ ! -L /dev ] || fail wrong-environment 3
    [ ! -e "$OUT" ] && [ ! -L "$OUT" ] || fail existing-directory 3
    umask 077
fi
# Leave dynamic evdev minors (>= 256) alone on this vendor 4.9 build.
# Do not assume that any given event index is always the touch panel.
touch=0; volume=0; power=0
set --
for path in "$SYS"/event*; do
    [ -d "$path" ] || continue
    id=${path##*/event}
    case "$id" in 0|[1-9]|[12][0-9]|3[01]) ;; *) continue ;; esac
    origin=$("$B" readlink -f "$path") || continue
    case "$origin" in /sys/devices/*/input/input[0-9]*/event"$id") ;; *) continue ;; esac
    [ "$("$B" readlink -f "$path/device")" = "${origin%/*}" ] || continue
    name=$("$B" cat "$path/device/name" 2>/dev/null) || continue
    case "$name" in
        fts)
            case "$origin" in */3-0049/input/*) ;; *) continue ;; esac
            [ "$touch" = 0 ] || fail duplicate-role 2
            touch=1 ;;
        gpio-keys)
            [ "$volume" = 0 ] || fail duplicate-role 2
            volume=1 ;;
        qpnp_pon)
            [ "$power" = 0 ] || fail duplicate-role 2
            power=1 ;;
        *) continue ;;
    esac
    dev=$("$B" cat "$path/dev" 2>/dev/null) || fail missing-dev 2
    [ "$dev" = "13:$((64+id))" ] || fail mismatched-dev 2
    set -- "$@" "$id"
    printf 'dipper.input.v1 role=%s node=event%s dev=%s\n' "$name" "$id" "$dev"
done
[ "$touch$volume$power" = 111 ] || fail not-ready 1
if [ "$publish" = 0 ]; then
    fail plan-only 0
fi
"$B" mkdir -m 0700 "$OUT" || fail mkdir-failed 3
[ "$("$B" stat -c '%a:%u:%g' "$OUT")" = 700:0:0 ] || fail directory-mode 4
for id in "$@"; do
    "$B" mknod -m 0600 "$OUT/event$id" c 13 "$((64+id))" || fail incomplete 4
    [ -c "$OUT/event$id" ] &&
        [ "$("$B" stat -c '%a:%u:%g:%t:%T' "$OUT/event$id")" = "600:0:0:d:$(printf '%x' "$((64+id))")" ] ||
        fail metadata-mismatch 4
done
printf 'dipper.input.v1 status=nodes-only count=%s\n' "$#"
