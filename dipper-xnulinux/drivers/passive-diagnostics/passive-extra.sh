#!/bin/ash
# SPDX-License-Identifier: MIT
# One read-only, locally filtered snapshot, for the SHA-pinned diagnostic RAM.
set +x
set +v
set +e
LC_ALL=C
export LC_ALL
[ "$#" = 0 ] || exit 64
S=/sys
G=$S/bus/platform/drivers/pil-q6v5-mss
D=$S/devices/platform

# Read only the modem's count; msm_subsys uses signed int, not unsigned.
number() {
    case "$1" in ''|*[!0-9]*|0?*|???????????*) return 1 ;; esac
    [ "$1" -le "$2" ] 2>/dev/null
}
value() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ -r "$1" ] &&
        IFS= read -r v 2>/dev/null < "$1"
}
state=unknown; count=unknown; matched=; unstable=no
for base in "$S/bus/msm_subsys/devices" "$G"/4080000.*mss \
            "$S/bus/platform/devices"/4080000.*mss "$D"/soc/4080000.*mss "$D"/4080000.*mss; do
    for dev in "$base"/subsys[0-9]*; do
        idx=${dev##*/subsys}
        case "$idx" in ''|*[!0-9]*|???*) continue ;; esac
        value "$dev/name" && [ "$v" = modem ] || continue
        value "$dev/state" || continue
        case "$v" in ONLINE|OFFLINE|OFFLINING) before=$v ;; *) continue ;; esac
        value "$dev/crash_count" && number "$v" 2147483647 || continue
        c=$v
        if ! value "$dev/state" || [ "$v" != "$before" ] ||
           ! value "$dev/name" || [ "$v" != modem ]; then
            unstable=yes
            continue
        fi
        if [ -n "$matched" ] && [ "$matched" != "$idx:$before:$c" ]; then unstable=yes; fi
        matched=$idx:$before:$c
        state=$before
        count=$c
    done
done
if [ "$unstable" = yes ]; then state=unstable; count=unknown; fi
printf 'dipper.ssr.v1 modem=%s crash_count=%s\n' "$state" "$count"

# A missing/unreadable/debugfs-not-already-mounted case is unknown, never zero.
# Never print raw stats (capability, firmware identity, addresses, other fields).
unknown() { printf 'dipper.icnss.v1 stats=unknown\n'; exit 2; }
base=$S/kernel/debug
stats=$base/icnss/stats
[ -d "$base" ] && [ ! -L "$base" ] && [ -x "$base" ] || unknown
kind=$(/bin/busybox stat -f -c %t "$base" 2>/dev/null) || unknown
case "$kind" in 64626720|0x64626720) ;; *) unknown ;; esac
[ -d "$base/icnss" ] && [ ! -L "$base/icnss" ] && [ -x "$base/icnss" ] &&
[ -f "$stats" ] && [ ! -L "$stats" ] && [ -r "$stats" ] || unknown
set -f
post=; done_count=; ready=; exits=; states=
while read -r key a b rest; do
    case "$key" in
        SERVER_ARRIVE|SERVER_EXIT|FW_READY)
            number "$a" 4294967295 && number "$b" 4294967295 && [ -z "$rest" ] || unknown
            case "$key" in
                SERVER_ARRIVE) [ -z "$post" ] || unknown; post=$a; done_count=$b ;;
                SERVER_EXIT) [ -z "$exits" ] || unknown; exits=$a:$b ;;
                FW_READY) [ -z "$ready" ] || unknown; ready=$a:$b ;;
            esac ;;
        State:)
            [ -z "$states" ] || unknown
            line="$a $b $rest"
            # 'read' may have supplied empty trailing columns.
            line=${line% }; line=${line% }
            case "$line" in 0x*'('*')') ;; *) unknown ;; esac
            hex=${line%%(*}; hex=${hex#0x}
            case "$hex" in ''|*[!0123456789abcdefABCDEF]*) unknown ;; esac
            flags=${line#*(}; flags=${flags%)}
            qmi=no; fw=no; probe=no
            case " | $flags | " in *' | QMI CONN | '*) qmi=yes ;; esac
            case " | $flags | " in *' | FW READY | '*) fw=yes ;; esac
            case " | $flags | " in *' | DRIVER PROBED | '*) probe=yes ;; esac
            states=yes ;;
    esac
done 2>/dev/null < "$stats" || unknown
[ -n "$post" ] && [ -n "$exits" ] && [ -n "$ready" ] && [ -n "$states" ] || unknown
printf 'dipper.icnss.v1 stats=visible arrive=%s:%s exit=%s ready=%s qmi=%s fw=%s probed=%s\n' \
    "$post" "$done_count" "$exits" "$ready" "$qmi" "$fw" "$probe"
exit 0
