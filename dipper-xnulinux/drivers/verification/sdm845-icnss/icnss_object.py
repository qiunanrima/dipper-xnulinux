#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Dipper v14: isolated ICNSS single-object Kbuild comparison. No final link."""
import argparse,hashlib,importlib.util,json,os,re,shutil,struct,tempfile,zipfile
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__)
for a in ("wifi","source","trim","host","tools","bc","patch"):
    p.add_argument("--"+a,type=lambda v:Path(v).resolve(strict=True),required=True)
args=p.parse_args()
os.umask(0o077)
cwd=Path.cwd().resolve()
def require(v,msg):
    if not v: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(p):return sha(p.read_bytes())
def text_hash(b):
    require(len(b)>64 and b[:6]==b'\x7fELF\x02\x01' and struct.unpack_from("<HH",b,16)==(1,183),"not ELF64 LE AArch64 ET_REL")
    off=struct.unpack_from('<Q',b,40)[0];size,n,sidx=struct.unpack_from('<HHH',b,58)
    require(size==64 and 0<sidx<n and off+size*n<=len(b),"bad section table")
    ss=[struct.unpack_from('<IIQQQQIIQQ',b,off+i*size) for i in range(n)]
    get=lambda s:b[s[4]:s[4]+s[5]]
    names=get(ss[sidx])
    return {names[s[0]:names.index(b'\0',s[0])].decode():sha(get(s)) for s in ss if s[2]&4 and s[5]}
def active(b):
    return {x for x in b.decode().splitlines() if x.startswith("CONFIG_") and "=" in x}
require(not any((d/".git").exists() for d in (cwd,*cwd.parents)), "isolated non-git cwd required")
require(digest(args.wifi)=="98c3255acf072e94a79ca361e42e1ae69ee4208bca2608efd6c2ea5e0ebca24b","wrong input")
require(digest(args.patch)=="6d0541e1d35c18b66ec7b72177cd4ffb086c37643594177dc70d0763b89b7be8","wrong patch")
dest=cwd/"icnss-receipt";dest.mkdir(mode=0o700)
watch="XNL49_DIPPER_WLFW_WATCH"
pre={"Kconfig":"9d97d94cdeae43584b9a0cf9214cfc4bf1cecf6da642d58b1e3c1783f111fed3","icnss.c":"bf8dc90f4a7cdf5f54e3b6a0867c2bd7037e0a44c7809cd27f7817120a10056f","qmi_interface.c":"b06b27a18d690992f6bfb1f505efb983ba9fc9eb6f1d02cde00a94fa82410e43","wlan_firmware_service_v01.h":"c1573c6d633a37431aa29f89129f7cdedd8ad554fe1d374952f9cb327b2db5e0","Makefile":"c0a10a05199df126e815d280ab7c9aa3b413d97f14876240972ba7f07d82155c"}
after={"icnss.c":"64a7f923a1227fc22aa10e99fa5ac9137d027457f644385f8b919f5205656385","icnss_wlfw_watch.h":"8719faeeb0d783fcfa56a723206b18220b4cb15d976e7929730a99bffc69435d"}
with tempfile.TemporaryDirectory(prefix=".mi8-icnss-",dir=cwd) as t:
    root=Path(t)
    with zipfile.ZipFile(args.wifi) as z:
        for n in ("check49.py","toolchain.json","0001-dipper-mpss-passive.patch"):
            (root/n).write_bytes(z.read(n))
    spec=importlib.util.spec_from_file_location("check49",root/"check49.py")
    k=importlib.util.module_from_spec(spec);spec.loader.exec_module(k)
    k.pin_tools(args.tools,args.bc,root)
    src,out=k.acquire(root,args.source)
    q=src/k.Q
    require(all(digest(q/n)==h for n,h in pre.items()),"wrong vendor source")
    k.stage_trim(src,out,args.trim,args.host)
    base=(out/".config").read_bytes()
    require(sha(base)==k.CFG_SHA,"baseline config mismatch")
    require({"CONFIG_"+n+"=y" for n in ("MSM_QMI_INTERFACE","ARCH_SDM845","SYSFS","ARM64_4K_PAGES","ICNSS")}<=active(base),"config prerequisites")
    for patch in (k.PATCH,):
        k.run("git","apply","--check","--whitespace=error-all",patch,cwd=src)
        k.run("git","apply","--whitespace=error-all",patch,cwd=src)
    target=k.Q/"icnss.o"
    record=dict(scope="AArch64 ICNSS object only; MPSS option off throughout, not full kernel, not wireless evidence.",vendor=k.TAR_SHA,config=k.CFG_SHA,toolchain=k.TOOLS_SHA,patch1=k.PATCH_SHA,patch2=digest(args.patch),source_inputs=pre,patched=after,stages={})
    undefs={}
    for name in ("baseline","default","enabled","back_off"):
        if name=="default":
            k.run("git","apply","--check","--whitespace=error-all",args.patch,cwd=src)
            k.run("git","apply","--whitespace=error-all",args.patch,cwd=src)
            require(all(digest(q/n)==v for n,v in after.items()),"candidate source mismatch")
            record["stacked_kconfig"]=digest(q/"Kconfig")
        if name!="baseline":
            prior=out;out=root/("out-"+name);out.mkdir();(out/".config").write_bytes((prior/".config").read_bytes())
        if name in ("enabled","back_off"):
            k.run(src/"scripts/config","--file",out/".config","-e" if name=="enabled" else "-d",watch,cwd=src)
        def make(t):
            k.run("make","-j2","-s","-C",src,"O="+str(out),*k.FLAGS,str(t),cwd=out)
        make("olddefconfig")
        cfg=(out/".config").read_bytes(); enabled=name=="enabled"
        require(active(cfg)==active(base)|({"CONFIG_"+watch+"=y"} if enabled else set()),"unplanned config delta in "+name)
        if name in ("default","back_off"):
            require(("# CONFIG_"+watch+" is not set").encode() in cfg,"not default-off")
        make(target)
        require((out/".config").read_bytes()==cfg,"config drift")
        require((out/"include/config/kernel.release").read_text().strip()=="4.9.337-perf","release")
        require([x.name for x in (out/k.Q).glob("*.o")]==["icnss.o"],"unexpected QCOM target")
        require(not (out/"vmlinux").exists() and not list(out.rglob("*.ko")) and not list((out/"arch/arm64/boot").glob("Image*")),"unexpected image")
        obj=(out/target).read_bytes()
        cmd=out/k.Q/".icnss.o.cmd";cc=cmd.read_text().splitlines()[0].split()
        require({"clang","--target=aarch64-linux-gnu","-Werror","-g0"}<=set(cc) and not any(t.startswith("-Wno-error") for t in cc),"compiler policy mismatch")
        execs=text_hash(obj)
        require(".text" in execs,"no text")
        names=k.run("llvm-nm",out/target).splitlines()
        undefs[name]={line.split()[-1] for line in k.run("llvm-nm","-u",out/target).splitlines() if line.strip()}
        markers=sorted({l.split()[-1] for l in names if "mi8w2" in l})
        require((b"mi8w2" in obj)==enabled and (b"sync_null=%u" in obj)==enabled and bool(markers)==enabled,"incorrect observer footprint in "+name)
        if enabled:
            require({"driver_create_file","driver_remove_file"}<=undefs[name],"attribute calls missing")
        check="include include/config/auto.conf\ninclude "+str(q/"Makefile")+"\n.PHONY: display\ndisplay:\n\t@printf '%s\\n' '$(obj-y)'\n"
        require(k.run("make","-sf","-","display",data=check,cwd=out).split().count("icnss.o")==1,"not obj-y")
        s=dict(sha256=sha(obj),size=len(obj),config=sha(cfg),command=digest(cmd),exec_sections=execs,undefined_count=len(undefs[name]),new_undefined=sorted(undefs[name]-undefs["baseline"]),dropped_undefined=sorted(undefs["baseline"]-undefs[name]),markers=markers,werror=True,member=True)
        record["stages"][name]=s
        (dest/(name+".o")).write_bytes(obj)
        (dest/(name+".json")).write_text(json.dumps(s,indent=2,sort_keys=True)+"\n")
        print(name,sha(obj),len(obj),"added externals",s["new_undefined"],"markers",markers,flush=True)
    st=record["stages"]
    record["baseline_default_exec_identical"]=st["baseline"]["exec_sections"]==st["default"]["exec_sections"]
    record["back_off_exact"]=st["default"]["sha256"]==st["back_off"]["sha256"]
    require(record["back_off_exact"] and undefs["baseline"]==undefs["default"]==undefs["back_off"],"off regression")
    k.run("git","apply","--reverse","--check","--whitespace=error-all",args.patch,cwd=src)
    (dest/"receipt.json").write_text(json.dumps(record,indent=2,sort_keys=True)+"\n")
    print("default equals back-off:",record["back_off_exact"],"baseline/default binary code identical:",record["baseline_default_exec_identical"],flush=True)

