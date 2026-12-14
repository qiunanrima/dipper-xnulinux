#!/bin/sh
# Dipper SDM845, Lineage Linux 4.9.337. Metadata by default; one bounded
# opt-in IRQ comparison on a test screen. No input stream, file writes or root.
set +x
set +v
set +e
set -f
LC_ALL=C
export LC_ALL
IRQ_ROOT=/sys/kernel/irq
pause() { /bin/busybox sleep "$1"; }

usage() {
    printf '%s\n' 'usage: irq-window.sh [list|touch|volume-up|volume-down]'
    exit 64
}
[ "$#" -le 1 ] || usage
mode=${1-list}
case "$mode" in
    list|touch|volume-up|volume-down) ;;
    *) usage ;;
esac
if [ ! -d "$IRQ_ROOT" ] || [ ! -r "$IRQ_ROOT" ] || [ ! -x "$IRQ_ROOT" ]; then
    printf '%s\n' 'dipper.irq.v1 status=sysfs-unavailable'
    exit 2
fi

# Match a whole action, not a substring. Never disclose the IRQ number or
# other action names. An IRQ shared with a second handler is inconclusive.
lookup() {
    which_action=$1
    irq_id=
    visibility=not-visible
    set +f
    for file in "$IRQ_ROOT"/[0-9]*/actions; do
        [ -r "$file" ] || continue
        IFS= read -r actions 2>/dev/null < "$file" || continue
        case ",$actions," in
            *",$which_action,"*)
                if [ "$actions" != "$which_action" ]; then
                    visibility=shared
                    break
                fi
                if [ -n "$irq_id" ]; then
                    visibility=ambiguous
                    break
                fi
                parent=${file%/actions}
                irq_id=${parent##*/}
                visibility=unique
                ;;
        esac
    done
    set -f
    [ "$visibility" = unique ]
}

case "$mode" in
    list)
        for pair in touch:fts volume-up:volume_up volume-down:qpnp_resin_status power:qpnp_kpdpwr_status; do
            lookup "${pair#*:}"
            printf 'target=%s action=%s\n' "${pair%:*}" "$visibility"
        done
        printf '%s\n' 'dipper.irq.v1 status=metadata-only'
        exit 0 ;;
    touch) action=fts ;;
    volume-up) action=volume_up ;;
    volume-down) action=qpnp_resin_status ;;
esac

inconclusive() {
    printf 'dipper.irq.v1 target=%s status=inconclusive reason=%s\n' "$mode" "$1"
    exit 2
}

# The 4.9 kernel reports one decimal uint32 per possible CPU, comma-separated.
# Reject syntax changes, counter wraps, resets or IRQ reassignment rather than
# inferring activity from a signed aggregate.
sample() {
    lookup "$action" || inconclusive "$visibility"
    if [ -n "$pinned" ] && [ "$irq_id" != "$pinned" ]; then
        inconclusive irq-changed
    fi
    pinned=$irq_id
    dir=$IRQ_ROOT/$irq_id
    IFS= read -r vector 2>/dev/null < "$dir/per_cpu_count" || inconclusive unreadable
    IFS= read -r after 2>/dev/null < "$dir/actions" || inconclusive binding-changed
    [ "$after" = "$action" ] || inconclusive binding-changed
    case "$vector" in
        ''|,*|*,|*,,*|*[!0-9,]*) inconclusive malformed ;;
    esac
    oldifs=$IFS
    IFS=,
    set -- $vector
    IFS=$oldifs
    [ "$#" -eq 8 ] || inconclusive cpu-layout
    for n do
        case "$n" in 0?*|???????????*) inconclusive malformed ;; esac
        [ "$n" -le 4294967295 ] 2>/dev/null || inconclusive malformed
    done
}

change() {
    left=$1,
    right=$2,
    advanced=no
    while [ -n "$left" ]; do
        a=${left%%,*}
        b=${right%%,*}
        [ "$b" -ge "$a" ] || inconclusive counter-reset
        [ "$b" -eq "$a" ] || advanced=yes
        left=${left#*,}
        right=${right#*,}
    done
}

pinned=
printf 'target=%s stage=baseline keep-still=2s\n' "$mode"
sample
start=$vector
pause 2 || inconclusive timer-unavailable
sample
baseline=$vector
change "$start" "$baseline"
[ "$advanced" = no ] || inconclusive baseline-active
printf 'target=%s stage=single-test window=5s\n' "$mode"
pause 5 || inconclusive timer-unavailable
sample
change "$baseline" "$vector"
if [ "$advanced" = yes ]; then
    printf 'dipper.irq.v1 target=%s status=irq-advanced evidence=irq-only\n' "$mode"
    exit 0
fi
printf 'dipper.irq.v1 target=%s status=no-irq-change evidence=irq-only\n' "$mode"
exit 1
