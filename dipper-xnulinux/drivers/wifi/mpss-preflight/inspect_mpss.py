# SPDX-License-Identifier: MIT
"""Read only the allowlisted local v14 images. No extraction, ADB, firmware or network."""
import argparse
from pathlib import Path
import re
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "dipper-twrp-input"))
import build_v14 as host
import inspect_recovery as fmt

INPUT_SHA = "4798a7c5b4c4324cacb014bbab9f3fd9432fc97bc1b8b94fff63ed236e435ef7"
BUILTIN = """MSM_SMEM MSM_PIL MSM_PIL_MSS_QDSP6V5 MSM_SUBSYSTEM_RESTART
MSM_SYSMON_GLINK_COMM MSM_GLINK MSM_GLINK_SMEM_NATIVE_XPRT IPC_ROUTER
IPC_ROUTER_SECURITY MSM_IPC_ROUTER_GLINK_XPRT MSM_QMI_INTERFACE QMI_ENCDEC
MSM_SERVICE_LOCATOR MSM_SERVICE_NOTIFIER ICNSS QCA_CLD_WLAN FW_LOADER
FW_LOADER_USER_HELPER FW_LOADER_USER_HELPER_FALLBACK MEM_SHARE_QMI_SERVICE""".split()
MSS = "/soc/qcom,mss@4080000"
EDGE = "/soc/qcom,glink-smem-native-xprt-modem@86000000"
RTR = "/soc/qcom,ipc_router"
XPRT = "/soc/qcom,ipc_router_modem_xprt"
WLAN = "/soc/qcom,icnss@18800000"
NEED = {
    MSS: {"compatible": "qcom,pil-q6v55-mss", "qcom,firmware-name": "modem",
          "qcom,pil-self-auth": "", "qcom,sequential-fw-load": ""},
    EDGE: {"compatible": "qcom,glink-smem-native-xprt", "label": "mpss"},
    RTR: {"compatible": "qcom,ipc_router", "qcom,node-id": 1},
    XPRT: {"compatible": "qcom,ipc_router_glink_xprt", "qcom,xprt-remote": "mpss",
           "qcom,glink-xprt": "smem", "qcom,ch-name": "IPCRTR",
           "qcom,xprt-linkid": 1, "qcom,xprt-version": 1},
    WLAN: {"compatible": "qcom,icnss", "qcom,wlan-msa-memory": 1048576},
}
HELPERS = set("""ueventd irsc_util pm-service pm-proxy rmt_storage tftp_server
pd-mapper cnss-daemon wpa_supplicant tqftpserv rmtfs""".split())
FIRMWARE = re.compile(r"(?:modem\.(?:mdt|b[0-9]{2,})|mba\.(?:mbn|b00))", re.I)
HOOK = re.compile(rb"firmware|/vendor/|/dev/subsys|msm_subsys|mdev|ueventd|modem|rmt_storage|"
                  rb"tftp_server|wlan|cnss|glink|pd-mapper|pm-service|per_mgr", re.I)


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def check_config(cfg):
    settings = dict(re.findall(r"^CONFIG_([A-Z0-9_]+)=(.*)$", cfg, re.M))
    require(all(settings.get(k) == "y" for k in BUILTIN), "built-in chain changed")
    require(settings.get("EXTRA_FIRMWARE") == '""', "review extra firmware")
    require("firmware_class.path=" not in cfg, "review built-in boot arguments")


def check_dt(tree):
    for node, props in NEED.items():
        require(node in tree and fmt.enabled(tree, node), "route node unavailable")
        for key, val in props.items():
            want = val.to_bytes(4, "big") if isinstance(val, int) else (val.encode() + b"\0" if val else b"")
            require(tree[node].get(key) == want, "Dipper route property mismatch")
    require("qcom,is-not-loadable" not in tree[MSS], "MSS load mode differs")
    require("qcom,default-peripheral" not in tree[RTR], "review IPC default vote")
    require("qcom,pil-label" not in tree[XPRT], "review GLINK PIL vote")
    require(b"firmware_class.path=" not in tree.get("/chosen", {}).get("bootargs", b""),
            "review DT firmware path")


def check_ram(paths, init):
    names = {n.rsplit("/", 1)[-1] for n in paths}
    require(not (HELPERS & names), "review named userspace helpers")
    require(not any(FIRMWARE.fullmatch(n) for n in names), "review named PIL assets")
    require(not any(n.startswith(("lib/firmware/", "vendor/firmware_mnt/")) for n in paths),
            "review firmware lookup roots")
    require(init and not HOOK.search(init), "review RAM init supply hooks")


def audit(path, digest, label):
    require(path.resolve() == path and path.is_file() and not path.is_symlink(), "need local regular image")
    require(path.stat().st_size < 40_000_000, "image too large")
    blob = path.read_bytes()
    require(host.sha(blob) == digest, "image digest mismatch")
    _, kernel, rd = host.split(blob)  # pins the kernel and all appended DTBs
    require(b"firmware_class.path=" not in blob[:4096], "review image firmware path")
    img, tail = fmt.inflate(kernel, 80_000_000)
    cfg = fmt.inflate(img.split(b"IKCFG_ST", 1)[1], 2_000_000)[0].decode()
    check_config(cfg)
    total = selected = 0
    while tail:
        dt, tail = fmt.fdt(tail)
        total += 1
        if "dipper" in fmt.string(dt[""].get("model", b"")).lower():
            check_dt(dt)
            selected += 1
    require((selected, total) == (12, 24), "unexpected DT composition")
    files = host.unpack(rd)
    check_ram(files, files["xnl-init"][1])
    print(f"{label} kernel_sha=matched builtins={len(BUILTIN)} dipper_routes={selected}/{selected} dt_total={total}")
    print(f"{label} ipc_default_peripheral=unset modem_xprt_pil_label=unset named_ram_PIL_assets=0 "
          "named_ram_helpers=0 init_supply_markers=0")
    print(f"{label} default_and_xprt_pil_votes=not-configured mpss_runtime=untested "
          "firmware_outside_image=unknown")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--with-input", action="store_true", help="also verify the separate input-only image")
    args = parser.parse_args()
    audit(host.BASE, host.BASE_HASH, "v14")
    if args.with_input:
        audit(host.OUT, INPUT_SHA, "v14-input")
