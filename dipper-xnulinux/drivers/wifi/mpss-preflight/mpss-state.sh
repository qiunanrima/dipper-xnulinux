#!/bin/ash
# SPDX-License-Identifier: MIT
# Do not open any /dev node. Only SSR name/state attributes are read.
set +x
set +v
set +e
[ "$#" = 0 ] || exit 64
LC_ALL=C
export LC_ALL
S=/sys
P=$S/bus/platform
G=$P/drivers
D=$S/devices/platform
visible() { [ -d "$1" ] && [ -r "$1" ] && [ -x "$1" ]; }
binding() {
    driver=$1
    shift
    result=unknown
    if visible "$driver"; then
        result=registered
        for entry in "$@"; do
            if visible "$entry/driver"; then result=bound; break; fi
        done
    elif visible "$G"; then
        result=not-observed
    fi
    printf '%s' "$result"
}

m=$G/pil-q6v5-mss
g=$G/msm_glink_smem_native_xprt
x=$G/ipc_router_glink_xprt
pil=$(binding "$m" "$m"/4080000.*mss)
smem=$(binding "$g" "$g"/*glink-smem-native-xprt-modem)
ipcr=$(binding "$x" "$x"/*ipc_router_modem_xprt)

# Attribute reads only. Unknown/permission denial, conflicting aliases or a
# transient state must never be classified as the modem being offline.
ssr=unknown
seen=no
scan_ssr() {
    for dir in "$@"; do
        visible "$dir" || continue
        [ "$ssr" != unknown ] || ssr=not-observed
        for entry in "$dir"/subsys[0-9]*; do
            n=${entry##*/subsys}
            case "$n" in ''|*[!0-9]*|???*) continue ;; esac
            visible "$entry" && [ -f "$entry/name" ] && [ ! -L "$entry/name" ] || continue
            IFS= read -r who 2>/dev/null < "$entry/name" || continue
            [ "$who" = modem ] || continue
            seen=yes
            if [ ! -f "$entry/state" ] || [ -L "$entry/state" ] ||
               ! IFS= read -r value 2>/dev/null < "$entry/state"; then continue; fi
            case "$value" in
                ONLINE) next=online ;;
                OFFLINE) next=offline ;;
                OFFLINING) next=offlining-or-initial ;;
                *) continue ;;
            esac
            case "$ssr" in
                unknown|not-observed) ssr=$next ;;
                "$next") : ;;
                *) ssr=unstable ;;
            esac
        done
    done
}
scan_ssr "$S/bus/msm_subsys/devices" "$m"/4080000.*mss "$P/devices"/4080000.*mss \
         "$D"/soc/4080000.*mss "$D"/4080000.*mss
if [ "$seen" = yes ] && [ "$ssr" = not-observed ]; then ssr=unknown; fi

# Directory metadata only; do not read or write firmware data or loading.
fw=unknown
for dir in "$S/class/firmware" "$m"/4080000.*mss/firmware "$P/devices"/4080000.*mss/firmware \
           "$D"/soc/4080000.*mss/firmware "$D"/4080000.*mss/firmware; do
    visible "$dir" || continue
    fw=not-observed
    for entry in "$dir"/modem.mdt "$dir"/modem.b[0-9][0-9] "$dir"/modem.b[0-9][0-9][0-9] \
                 "$dir"/mba.mbn "$dir"/mba.b00; do
        if visible "$entry" && [ -f "$entry/loading" ]; then fw=visible; break; fi
    done
    [ "$fw" = visible ] && break
done

printf 'dipper.mpss.v1 pil=%s smem=%s ipcr=%s\n' "$pil" "$smem" "$ipcr"
printf 'dipper.mpss.v1 modem=%s fw_fallback=%s channel=unverified\n' "$ssr" "$fw"
case "$ssr" in online|offline) exit 0 ;; *) exit 2 ;; esac
