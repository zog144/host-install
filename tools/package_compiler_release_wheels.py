"""Separate R5-only recovery and Fonts compiler package inputs.

Build/test on disposable AL2023. Native staging requires a matching independent
host-deploy verifier selection and actual preceding-release rollback evidence.
Never transplant a runner venv or enable a lane from this manifest.
"""
import argparse
import base64
import csv
from email.parser import BytesParser
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tarfile
import zipfile
from zog.host_install import compiler_controller_versioned_install as installer

PROFILES = {
    "r5": {
        "root-control": "37dec2d88e48dd35ed7fe8faf7052a698261a83a",
        "box-control": "52699d3a4e495c96be2c5aa3eb3508fd111fb9b9",
        "image-build": "3451012aa81f0630b2326035613f2e55df0a2c7d"
    },
    "fonts": {
        "root-control": "4d1e3c0e18f9474f328d13fadb0688d8a63898a4",
        "box-control": "b5903779e72ea852a125a268dcd35189339dc4ae",
        "image-build": "1d73b01f22d6b8e4cd4e523140497016595ff5c9"
    }
}
VERSIONS={"root-control":"0.1.0","box-control":"0.1.0","image-build":"0.2.0.dev5","dbus-next":"0.2.3"}
SCHEMA="zog-compiler-release-wheelhouse-v1"
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def git(path,*args):
    return subprocess.check_output(["git","-C",str(path),*args])
def audit_wheel(p):
    raw=p.read_bytes()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        members={}
        for i in z.infolist():
            n=i.filename.rstrip("/")
            need(n and not n.startswith("/") and "\\" not in n and
                 all(x not in ("",".","..") for x in n.split("/")) and n not in members and
                 (i.external_attr>>16)&0o170000 in (0,0o100000,0o040000),"unsafe wheel member")
            if i.is_dir():continue
            members[n]=z.read(i)
        records=[n for n in members if n.endswith(".dist-info/RECORD")]
        need(len(records)==1,"ambiguous RECORD")
        rec=records[0];meta=BytesParser().parsebytes(members[rec.rsplit("/",1)[0]+"/METADATA"])
        seen=set()
        for name,h,size in csv.reader(io.StringIO(members[rec].decode("utf8"))):
            need(name in members and name not in seen,"foreign RECORD member");seen.add(name)
            expected="sha256="+base64.urlsafe_b64encode(hashlib.sha256(members[name]).digest()).decode().rstrip("=")
            need((h==size=="") if name==rec else (h==expected and size==str(len(members[name]))),"RECORD mismatch")
        need(seen==set(members),"unrecorded bytes")
        names=meta.get_all("Name");versions=meta.get_all("Version")
        need(len(names)==len(versions)==1,"ambiguous wheel identity")
        name=re.sub(r"[-_.]+","-",names[0]).lower()
        return name,{"filename":p.name,"version":versions[0],"sha256":sha(raw),"record_sha256":sha(members[rec]),"record_members":len(members),"size":len(raw)},members

def build(profile,companions,out):
    need(sys.version_info[:2]==(3,12) and Path("/.dockerenv").is_file(),"disposable AL2023 Python 3.12 only")
    out.mkdir();wheelhouse=out/"wheels";wheelhouse.mkdir()
    sources={}
    with tempfile.TemporaryDirectory() as tmp:
        for name,pin in PROFILES[profile].items():
            checkout=companions/name
            rev,digest=installer._source_inventory(checkout)
            need(rev==pin,"wrong exact source")
            sources[name]={"revision":rev,"source_tree_sha256":digest}
            print("ZOG_COMPILER_SOURCE_SELECTION",profile,name,rev,digest,flush=True)
            raw=git(checkout,"archive","--format=tar",pin);src=Path(tmp)/name;src.mkdir()
            with tarfile.open(fileobj=io.BytesIO(raw)) as tar:tar.extractall(src,filter="data")
            project=src/"box-control" if name=="box-control" else src
            subprocess.run([sys.executable,"-m","pip","wheel","--no-deps","--no-build-isolation",
                            "-w",str(wheelhouse),str(project)],check=True)
            p,=wheelhouse.glob(name.replace("-","_")+"-*.whl")
            n,row,members=audit_wheel(p);need(n==name and row["version"]==VERSIONS[name],"wrong component wheel")
            tree=src/("box-control/src" if name=="box-control" else "src");prefix="zog/"+name.replace("-","_")+"/"
            expected={str(p.relative_to(tree)):p.read_bytes() for p in (tree/prefix).rglob("*") if p.is_file() and p.suffix in (".py",".c")}
            need(expected and {n:b for n,b in members.items() if n.startswith(prefix) and n.endswith((".py",".c"))}==expected,"wheel/source bytes differ")
        subprocess.run([sys.executable,"-m","pip","download","--only-binary=:all:","--no-deps",
                        "-d",str(wheelhouse),"dbus-next==0.2.3"],check=True)
    wheels={}
    for p in sorted(wheelhouse.glob("*.whl")):
        n,row,_=audit_wheel(p);need(n not in wheels,"duplicate archive");wheels[n]=row
    need({n:r["version"] for n,r in wheels.items()}==VERSIONS,"wrong wheel closure")
    # Each packaging attempt is distinct. The native owner must use a new
    # independently selected release ID and install at the final prefix.
    key=dict(profile=profile,sources=sources,wheels=wheels,run=os.environ["GITHUB_RUN_ID"],
             attempt=os.environ["GITHUB_RUN_ATTEMPT"],packager_revision=os.environ["PACKAGER_REVISION"])
    release=sha(canonical(key))[:32]
    runtime=Path("/opt/zog/compiler-runtime/versions")/release
    need(not runtime.exists(),"reference release already exists")
    runtime.mkdir(parents=True,mode=0o700)
    subprocess.run([sys.executable,"-m","venv","--copies",str(runtime/"venv")],check=True)
    installer._normalize_new_venv(runtime/"venv")
    python=runtime/"venv/bin/python"
    subprocess.run([str(python),"-m","pip","install","--no-index","--no-deps","--no-compile",
                    *map(str,sorted(wheelhouse.glob("*.whl")))],check=True)
    subprocess.run([str(python),"-m","pip","check"],check=True)
    program="import zog.root_control, zog.box_control, zog.image_build, zog.image_build.remote_operations; from zog.root_control.build import authenticated_build_peer; assert authenticated_build_peer((0,0))==(0,0)"
    subprocess.run([str(python),"-I","-B","-c",program],check=True)
    if profile=="fonts":
        subprocess.run([str(python),"-I","-B","-c","import zog.image_build.box_control_adapter; from zog.box_control.build_jobs import BuildJobs"],check=True)
    launcher=runtime/"venv/bin/root-control"
    need(launcher.is_file() and not launcher.is_symlink() and os.access(launcher,os.X_OK),"missing actual root-control wrapper")
    (runtime/"bin").mkdir(mode=0o700);shutil.copy2(launcher,runtime/"bin/root-control")
    installed={}
    for name,path in {"root-control":"zog/root_control/build.py","box-control":"zog/box_control/build_jobs.py",
                      "image-build":"zog/image_build/box_control_adapter.py"}.items():
        site=runtime/"venv/lib/python3.12/site-packages"
        module=site/path;record,=site.glob(name.replace("-","_")+"-*.dist-info/RECORD")
        b=module.read_bytes();raw=record.read_bytes();entry=[r for r in csv.reader(io.StringIO(raw.decode())) if r[0]==path]
        need(entry==[[path,"sha256="+base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip("="),str(len(b))]],"installed critical module RECORD differs")
        installed[name]={"module":str(module.relative_to(runtime)),"module_sha256":sha(b),
                         "record":str(record.relative_to(runtime)),"record_sha256":sha(raw)}
    manifest=dict(schema=SCHEMA,profile=profile,reference_release_id=release,sources=sources,wheels=wheels,
                  reference_installed=installed,reference_launcher_sha256=sha(launcher.read_bytes()),
                  reference_interpreter_sha256=sha(python.read_bytes()),
                  reference_runtime_tree_sha256=installer._inventory(Path("/"),runtime),
                  native_installed=False,selection_approved=False,execution_authorized=False,
                  requires_actual_predecessor_receipt=True,matching_independent_verifier_required=True)
    (out/"manifest.json").write_bytes(canonical(manifest))
    verify(profile,out,sha(canonical(manifest)))
    print("ZOG_COMPILER_WHEELHOUSE",profile,sha(canonical(manifest)),json.dumps(manifest,sort_keys=True),flush=True)
def verify(profile,root,expected):
    raw=(root/"manifest.json").read_bytes();need(sha(raw)==expected,"independent manifest digest required")
    m=json.loads(raw)
    need(canonical(m)==raw and m["schema"]==SCHEMA and m["profile"]==profile and
         all(m[k] is False for k in ("native_installed","selection_approved","execution_authorized")) and
         m["requires_actual_predecessor_receipt"] is True and m["matching_independent_verifier_required"] is True,"foreign manifest")
    need(set(m["sources"])==set(PROFILES[profile]) and all(m["sources"][n]["revision"]==r for n,r in PROFILES[profile].items()),"foreign source")
    observed={}
    for p in sorted((root/"wheels").iterdir()):
        need(p.is_file() and not p.is_symlink() and p.suffix==".whl","foreign wheel object")
        n,row,_=audit_wheel(p);need(n not in observed,"duplicate archive");observed[n]=row
    need(observed==m["wheels"] and {n:r["version"] for n,r in observed.items()}==VERSIONS,"wheelhouse differs")
    return m
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("build","verify"));p.add_argument("profile",choices=PROFILES)
    p.add_argument("bundle",type=Path);p.add_argument("--companions",type=Path);p.add_argument("--manifest-sha256")
    a=p.parse_args()
    if a.action=="build":build(a.profile,a.companions.resolve(),a.bundle.resolve())
    else:
        verify(a.profile,a.bundle.resolve(),a.manifest_sha256)
        print("VERIFIED_COMPILER_WHEELHOUSE_ONLY")
if __name__=="__main__":main()
