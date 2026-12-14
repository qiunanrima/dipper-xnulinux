"""Syntax-only AArch64 check via libclang 19, mock types. No device interaction."""
from pathlib import Path
import ctypes as C
import re

def source(patch, filename):
    split = patch.split("diff --git a/drivers/soc/qcom/" + filename + " ",1)[1]
    split = split.split("\ndiff --git ",1)[0]
    return "".join(line[1:] for line in split.splitlines(True)
                   if line.startswith("+") and not line.startswith("+++ "))


def unit(patch):
    stub = """
typedef _Bool bool;
typedef long ssize_t;
#define true 1
#define false 0
#define NULL ((void *)0)
#define ENOENT 2
#define EAGAIN 11
#define EIO 5
#define ENODATA 61
#define ETIMEDOUT 110
#define PAGE_SIZE 4096U
int scnprintf(char *, unsigned long, const char *, ...) __attribute__((format(printf,3,4)));
int strcmp(const char *, const char *);
#define DEFINE_SPINLOCK(name) int name
#define spin_lock_irqsave(lock, flags) do { (flags)=0; (void)(lock); } while (0)
#define spin_unlock_irqrestore(lock, flags) do { (void)(flags); (void)(lock); } while (0)
struct device { int unused; };
struct device_attribute { ssize_t (*show)(struct device *, struct device_attribute *, char *); };
struct desc {const char *name;};
struct subsys_device {struct desc *desc; int count;};
struct subsys_device *to_subsys(struct device *dev);
#define __ATTR(name,mode,get,set) {get}
"""
    h = source(patch,"xnl49_mpss_watch.h")
    c = source(patch,"xnl49_mpss_watch.c")
    ss = source(patch,"subsystem_restart.c")
    nt = source(patch,"subsystem_notif.c")
    pl = source(patch,"peripheral-loader.c")
    attr = ss.split("\n#endif",1)[0] + "\n#endif\n"
    decl = next(line for line in ss.splitlines() if "__ATTR" in line)
    calls = "\n".join(line for line in (nt+ss).splitlines() if "xnl49_mpss_note(" in line)
    assert len(calls.splitlines()) == 7
    snippets = (attr + "struct device_attribute sample[] = {\n#ifdef CONFIG_XNL49_MPSS_WATCH\n"
                + decl + "\n#endif\n{NULL}};\n"
                + "void observe(const char *name, const char *subsys_name, struct subsys_device *subsys, struct desc *desc, char *fw_name, int ret) {\n"
                + pl + "\n" + calls + "\n}\n")
    joined = stub + "\n" + h + "\n#ifdef CONFIG_XNL49_MPSS_WATCH\n" + c + "\n#endif\n" + snippets
    return re.sub(r"^#include.*$", "", joined, flags=re.MULTILINE)


def parse(code, enabled):
    lib=C.CDLL("libclang-19.so.1")
    vp=C.c_void_p
    cp=C.c_char_p
    ui=C.c_uint
    class Unsaved(C.Structure):
        _fields_=[("Filename",cp),("Contents",cp),("Length",C.c_ulong)]
    class CString(C.Structure):
        _fields_=[("data",vp),("flags",ui)]
    def api(name,result,*args):
        fn=getattr(lib,"clang_"+name)
        fn.argtypes=args
        fn.restype=result
        return fn
    index=api("createIndex",vp,C.c_int,C.c_int)(0,0)
    name=b"observer_arm64_syntax.c"
    args=[b"--target=aarch64-linux-gnu", b"-std=gnu89", b"-ffreestanding", b"-nostdinc",
          b"-Wall", b"-Werror", b"-Wdeclaration-after-statement", b"-fsyntax-only"]
    if enabled:
        args.append(b"-DCONFIG_XNL49_MPSS_WATCH=1")
    data=code.encode("ascii")
    contents=Unsaved(name,data,len(data))
    tu=vp()
    ret=api("parseTranslationUnit2",C.c_int,vp,cp,C.POINTER(cp),C.c_int,C.POINTER(Unsaved),ui,ui,C.POINTER(vp))(
        index,name,(cp*len(args))(*args),len(args),C.byref(contents),1,0,C.byref(tu))
    if ret:
        raise RuntimeError("libclang parse status "+str(ret))
    errors=[]
    for i in range(api("getNumDiagnostics",ui,vp)(tu)):
        diag=api("getDiagnostic",vp,vp,ui)(tu,i)
        s=api("formatDiagnostic",CString,vp,ui)(diag,3)
        errors.append(api("getCString",cp,CString)(s).decode())
        api("disposeString",None,CString)(s)
        api("disposeDiagnostic",None,vp)(diag)
    api("disposeTranslationUnit",None,vp)(tu)
    api("disposeIndex",None,vp)(index)
    if errors:
        raise RuntimeError("\n".join(errors))
    print("AArch64 mock declarations: enabled=%s syntax PASS" % enabled)


if __name__ == "__main__":
    patch=(Path(__file__).resolve().parent/"0001-dipper-mpss-passive.patch").read_text()
    text=unit(patch)
    parse(text,False)
    parse(text,True)
