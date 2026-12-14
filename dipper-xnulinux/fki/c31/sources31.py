#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Return a flat-input manifest. Does not retrieve, publish or modify those sources."""
import sys,json
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from seal31 import ARCHIVES, check, sha


def describe(sealed):
    sys.path[:0]=[str(sealed/"c25"),str(sealed/"c29")]
    import restore, init29
    a,b=restore.PINS,init29.PINS
    check(len(a|b)==14 and len(set(a)&set(b))==8 and all(a[k]==b[k] for k in set(a)&set(b)), "mismatched source pins")
    info={key:json.loads((sealed/key/"sources.json").read_text()) for key in ARCHIVES}
    out={"archives": {label:{"name":name+".zip","sha256":h} for label,(name,n,h) in ARCHIVES.items()}}
    x=info["c25"]; y=info["c29"]
    check(x["lineage"]==y["lineage"],"different kernel")
    out["lineage"]=x["lineage"]
    covered=set()
    for key in ["public","private"]:
        v,w=x[key],y[key]
        check(v["revision"]==w["revision"] and v["repository"]==w["repository"],"different source base")
        files=v["files"]|w["files"]
        check(not covered & set(files),"ambiguous input")
        covered.update(files)
        out[key]={"repository":v["repository"],"revision":v["revision"],
                  "inputs":{n:{"source":p,"sha256":(a|b)[n]} for n,p in files.items()}}
    check(covered==set(a|b),"missing source paths")
    return out


if __name__=="__main__":
    print(json.dumps(describe(Path(sys.argv[1]).absolute()),indent=2,sort_keys=True))