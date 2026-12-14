# SPDX-License-Identifier: GPL-2.0-only
# Continuation functions accept only the fresh vendor extraction made by build33.sh.
join33() {
    test ! -e "$k/drivers/dipper_fki49"
    python3 -IB "$here/prepare33.py" "$b" "$C29_ZIP" "$C30S_ZIP" "$INPUTS"
    cmp "$here/board33.patch" "$b/proof/board33.patch"
    mkllvm olddefconfig
    grep -qx '# CONFIG_XNL49_DIPPER_FKI_DIAG is not set' "$o/.config"
    grep -v XNL49 "$o/.config" | cmp "$b/proof/stock.config" -
    cp "$o/.config" "$b/proof/default.config"
}
enable33() {
    "$k/scripts/config" --file "$o/.config" --enable XNL49_DIPPER_FKI_DIAG
    mkllvm olddefconfig
    grep -qx 'CONFIG_XNL49_DIPPER_FKI_DIAG=y' "$o/.config"
    grep -v XNL49 "$o/.config" | cmp "$b/proof/stock.config" -
    cp "$o/.config" "$b/proof/on.config"
}
strict33() (
    # Independent object-only build with the original -g, without KCFLAGS or KAFLAGS.
    o="$b/check"
    mkdir -m700 "$o"
    export HOME="$o" TMPDIR="$o"
    cp "$b/proof/stock.config" "$o/.config"
    mkllvm olddefconfig
    cmp "$o/.config" "$b/proof/default.config"
    mkllvm drivers/dipper_fki49/
    cp "$o/drivers/dipper_fki49/built-in.o" "$o/default.a"
    "$k/scripts/config" --file "$o/.config" --enable XNL49_DIPPER_FKI_DIAG
    mkllvm olddefconfig
    cmp "$o/.config" "$b/proof/on.config"
    mkllvm drivers/dipper_fki49/
    mkllvm arch/arm64/kernel/process.o kernel/reboot.o drivers/power/reset/msm-poweroff.o \
        drivers/usb/dwc3/dwc3-msm.o drivers/usb/dwc3/gadget.o drivers/usb/gadget/configfs.o \
        drivers/usb/gadget/function/f_fs.o drivers/usb/gadget/udc/core.o
    mkllvm dtbs
    hash_dts fresh
    python3 -IB "$here/object33.py" "$o" "$b/proof/strict.json"
    python3 -IB "$here/route33.py" "$k" "$o" "$b/proof/routes.json"
)
return33() {
    "$k/scripts/config" --file "$o/.config" --disable XNL49_DIPPER_FKI_DIAG
    mkllvm olddefconfig
    cmp "$o/.config" "$b/proof/default.config"
    make_image return-off
    capture return-off
}
