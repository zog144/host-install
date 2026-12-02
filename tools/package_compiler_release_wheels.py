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

from zog.host_install.compiler_release_offline import (
    PROFILES, SCHEMA, versions, need, sha, canonical, git, audit_wheel, verify, install_wheels,
)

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
            n,row,members=audit_wheel(p);need(n==name and row["version"]==versions(profile)[name],"wrong component wheel")
            tree=src/("box-control/src" if name=="box-control" else "src");prefix="zog/"+name.replace("-","_")+"/"
            expected={str(p.relative_to(tree)):p.read_bytes() for p in (tree/prefix).rglob("*") if p.is_file() and p.suffix in (".py",".c")}
            need(expected and {n:b for n,b in members.items() if n.startswith(prefix) and n.endswith((".py",".c"))}==expected,"wheel/source bytes differ")
        subprocess.run([sys.executable,"-m","pip","download","--only-binary=:all:","--no-deps",
                        "-d",str(wheelhouse),"dbus-next==0.2.3"],check=True)
    wheels={}
    for p in sorted(wheelhouse.glob("*.whl")):
        n,row,_=audit_wheel(p);need(n not in wheels,"duplicate archive");wheels[n]=row
    need({n:r["version"] for n,r in wheels.items()}==versions(profile),"wrong wheel closure")
    # Each packaging attempt is distinct. The native owner must use a new
    # independently selected release ID and install at the final prefix.
    key=dict(profile=profile,sources=sources,wheels=wheels,run=os.environ["GITHUB_RUN_ID"],
             attempt=os.environ["GITHUB_RUN_ATTEMPT"],packager_revision=os.environ["PACKAGER_REVISION"])
    release=sha(canonical(key))[:32]
    runtime=Path("/opt/zog/compiler-runtime/versions")/release
    need(not runtime.exists(),"reference release already exists")
    runtime.mkdir(parents=True,mode=0o700)
    with tempfile.TemporaryDirectory(prefix="compiler-provenance-",dir="/root") as scratch:
        measured=install_wheels(profile,runtime,Path(sys.executable),out,{"wheels":wheels},probe_dir=Path(scratch))
    installed={role:measured["installed"][role] for role in PROFILES[profile]}
    print("ZOG_COMPILER_REFERENCE_PROBE",profile,json.dumps(measured["probe"],sort_keys=True),flush=True)
    manifest=dict(schema=SCHEMA,profile=profile,reference_release_id=release,sources=sources,wheels=wheels,
                  reference_installed=installed,reference_launcher_sha256=measured["launcher_sha256"],
                  reference_interpreter_sha256=measured["interpreter_sha256"],
                  reference_runtime_tree_sha256=installer._inventory(Path("/"),runtime),
                  native_installed=False,selection_approved=False,execution_authorized=False,
                  requires_actual_predecessor_receipt=True,matching_independent_verifier_required=True)
    (out/"manifest.json").write_bytes(canonical(manifest))
    verify(profile,out,sha(canonical(manifest)))
    print("ZOG_COMPILER_WHEELHOUSE",profile,sha(canonical(manifest)),json.dumps(manifest,sort_keys=True),flush=True)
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
