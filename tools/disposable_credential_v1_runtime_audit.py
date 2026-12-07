#!/usr/bin/env python3
"""Installed disposable closure readback. No service or credential execution."""
import argparse
import base64
import hashlib
import importlib.metadata as md
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys

EXPECTED = {
    "host-install": ("host-install", "zog.host_install.cli:main"),
    "station-access": ("station-access", "zog.station_access.cli:main"),
    "archive-mirror": ("archive-mirror", "zog.archive_mirror.cli:main"),
    "root-control": ("root-control", "zog.root_control.daemon:main"),
    "box-control": ("box-control", "zog.box_control.cli:main"),
    "network-register": ("network-register", "zog.network_register.cli:main"),
    "host-deploy": ("host-deploy", "zog.host_deploy.cli:main"),
}
VERSIONS = {"station-access":"0.4.29","archive-mirror":"0.4.2","host-identify":"0.3.5",
            "host-install":"0.14.9","root-control":"0.1.0","box-control":"0.1.0",
            "image-build":"0.2.0.dev5","network-register":"0.12.0"}

def need(ok,msg):
    if not ok:raise RuntimeError(msg)

def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def audit(launcher):
    need(sys.flags.isolated and sys.dont_write_bytecode and sys.prefix!=sys.base_prefix,
         "fresh isolated venv required")
    prefix=Path(sys.prefix).resolve()
    need(os.geteuid()==0,"root-owned fixture runtime required")
    # No ambient dependency source, no selective exclusions or ignored exit.
    check=subprocess.run([sys.executable,"-I","-B","-m","pip","--isolated","check"],
                         check=True,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    need(check.stdout.strip()=="No broken requirements found.","unexpected pip check output")
    installed=prefix/"launcher.py"
    need(installed.is_file() and not installed.is_symlink() and sha(launcher)==sha(installed),
         "selected launcher differs")
    need(installed.stat().st_uid==0 and stat.S_IMODE(installed.stat().st_mode)==0o444,"launcher custody differs")
    # Only load its declarations, not main or any fixture creation.
    runpy.run_path(str(installed))["check_installed"]()
    result={}
    for d in md.distributions():
        name=d.metadata["Name"].lower().replace("_","-")
        need(name not in result,"duplicate installed distribution "+name)
        files=d.files
        need(files is not None,"missing RECORD "+name)
        hashed=[];unhashed=[]
        for row in files:
            p=Path(d.locate_file(row))
            need(p.resolve().is_relative_to(prefix),"RECORD outside isolated prefix: "+name)
            st=p.lstat()
            need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==0
                 and not st.st_mode&0o022,"unsafe installed RECORD member "+str(row))
            if row.hash is None:
                # pip bootstrap may contain generated pyc; component and
                # dependency wheels are installed with --no-compile.
                need(str(row).endswith(".dist-info/RECORD") or
                     (name=="pip" and p.suffix==".pyc"),"unexpected unhashed RECORD member "+str(row))
                need(row.size is None,"unhashed RECORD size present")
                unhashed.append(str(row));continue
            digest=sha(p)
            need(row.hash.mode=="sha256" and row.hash.value==
                 base64.urlsafe_b64encode(bytes.fromhex(digest)).decode().rstrip("=")
                 and row.size==st.st_size,"installed RECORD mismatch "+str(row))
            hashed.append({"path":str(row),"sha256":digest,"size":st.st_size})
        result[name]={"version":d.version,"requires":d.requires or [],
                      "hashed":hashed,"unhashed":unhashed,"entry_points":[]}
        for ep in d.entry_points:
            if ep.group!="console_scripts":continue
            wrapper=prefix/"bin"/ep.name
            need(wrapper.is_file() and not wrapper.is_symlink(),"missing console wrapper "+ep.name)
            need(wrapper.stat().st_uid==0 and not wrapper.stat().st_mode&0o022
                 and wrapper.stat().st_mode&0o111,"unsafe console wrapper "+ep.name)
            need(any(Path(d.locate_file(row)).resolve()==wrapper for row in files if row.hash),
                 "console wrapper not hashed in RECORD "+ep.name)
            result[name]["entry_points"].append({"name":ep.name,"value":ep.value,
                                                  "wrapper_sha256":sha(wrapper)})
        if name in EXPECTED:
            entry,value=EXPECTED[name]
            matches=[ep for ep in d.entry_points if ep.group=="console_scripts" and ep.name==entry]
            need(len(matches)==1 and matches[0].value==value,"wrong component entry point "+name)
            # Import selected callable only; no CLI invocation or service.
            need(callable(matches[0].load()),"unloadable component entry point "+name)
    need(all(name in result and result[name]["version"]==v for name,v in VERSIONS.items()),
         "wrong component versions")
    need(all(name in result for name in EXPECTED),"missing component entry point")
    station=result["station-access"]["requires"]
    need("host-identify==0.3.5" in station and "archive-mirror==0.4.2" in station,
         "station requirement mismatch")
    return {"schema":"zog-disposable-installed-closure-v1","pip_check":check.stdout.strip(),
            "launcher_sha256":sha(installed),"python":sys.version,"prefix":str(prefix),
            "distributions":result,"native_runtime_accepted":False}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("launcher",type=Path);p.add_argument("report",type=Path)
    a=p.parse_args();v=audit(a.launcher)
    a.report.write_text(json.dumps(v,sort_keys=True,indent=2)+"\n")
    print("DISPOSABLE_CLOSURE_PASS",v["launcher_sha256"],len(v["distributions"]),
          sum(len(d["hashed"]) for d in v["distributions"].values()))
