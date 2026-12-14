#!/bin/ash
# SPDX-License-Identifier: MIT
# One snapshot using ash built-ins only. No file contents, network or device I/O.
set +x
set +v
set +e
LC_ALL=C
export LC_ALL
[ "$#" = 0 ] || exit 64
S=/sys
P=$S/bus/platform
D=$S/devices/platform
G=$P/drivers/icnss

# A missing alias or a hidden target is not evidence of missing hardware.
visible() { [ -d "$1" ] && [ -r "$1" ] && [ -x "$1" ]; }
decimal() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }
host=unknown; control=unknown; svc=unknown; phy=unknown; net=unknown; link=unknown
if visible "$G"; then
    host=registered
    for ep in "$G"/*; do
        if visible "$ep/driver"; then host=bound; break; fi
    done
elif visible "$P/drivers"; then
    host=not-observed
fi
if [ "$host" != bound ]; then
    for ep in "$P/devices"/18800000.*icnss "$D"/soc/18800000.*icnss "$D"/18800000.*icnss; do
        if visible "$ep/driver"; then host=endpoint-bound-unattributed; break; fi
    done
fi
for class in "$S/class/wlan" "$S/devices/virtual/wlan"; do
    visible "$class" || continue
    control=not-observed
    if visible "$class/wlan" && [ -f "$class/wlan/dev" ]; then
        control=visible; break
    fi
done

# SDM845 vendor IPC router: service 0x45, version 1, instance 0.
# A service advertisement is not a QMI handshake or an FW_READY indication.
for base in "$P/devices" "$D"; do
    visible "$base" || continue
    svc=not-observed
    for ep in "$base"/SVC00000045:00000001.*; do
        suffix=${ep##*SVC00000045:00000001.}
        case "$suffix" in ''|0*|*[!0-9]*) continue ;; esac
        visible "$ep" || continue
        svc=advertised; break
    done
    [ "$svc" = advertised ] && break
done

for base in "$S/class/ieee80211" "$G"/*/ieee80211 "$P/devices"/18800000.*icnss/ieee80211 \
            "$D"/soc/18800000.*icnss/ieee80211 "$D"/18800000.*icnss/ieee80211; do
    visible "$base" || continue
    phy=not-observed
    for ep in "$base"/phy[0-9]*; do
        decimal "${ep##*/phy}" && visible "$ep" || continue
        phy=visible; break
    done
    [ "$phy" = visible ] && break
done
for base in "$S/class/net" "$G"/*/net "$P/devices"/18800000.*icnss/net \
            "$D"/soc/18800000.*icnss/net "$D"/18800000.*icnss/net; do
    visible "$base" || continue
    [ "$net" != unknown ] || net=not-observed
    [ "$link" != unknown ] || link=not-observed
    for ep in "$base"/wlan[0-9]*; do
        decimal "${ep##*/wlan}" && visible "$ep" || continue
        net=visible
        if visible "$ep/phy80211"; then link=wlan; break; fi
    done
    [ "$link" != wlan ] || break
    # Other interface names count only as unattributed PHY-linked evidence.
    for ep in "$base"/*/phy80211; do
        if visible "$ep"; then link=unattributed; break; fi
    done
done

checkpoint=unresolved
case "$host" in bound|registered) checkpoint=driver ;; esac
[ "$control" != visible ] || checkpoint=driver
[ "$svc" != advertised ] || checkpoint=wlfw-advertised
[ "$phy" != visible ] || checkpoint=phy-visible
[ "$net" != visible ] || checkpoint=netdev-name-only
case "$link" in
    wlan) checkpoint=wlan-phy-linked ;;
    unattributed) [ "$net" = visible ] || checkpoint=other-phy-linked ;;
esac
coverage=observed
case "$host:$control:$svc:$phy:$net:$link" in *unknown*) coverage=partial ;; esac
printf 'dipper.wifi.v1 icnss=%s hdd_control=%s wlfw=%s\n' "$host" "$control" "$svc"
printf 'dipper.wifi.v1 phy=%s wlan=%s phy_link=%s\n' "$phy" "$net" "$link"
printf 'dipper.wifi.v1 checkpoint=%s coverage=%s evidence=metadata-only\n' "$checkpoint" "$coverage"
[ "$coverage" = observed ] || exit 2
exit 0
