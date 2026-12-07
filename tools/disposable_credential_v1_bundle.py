#!/usr/bin/env python3
"""Prepare or independently verify the #47 disposable offline wheel bundle.

No target interpreter/import execution during verify. The independently selected
manifest SHA256 is mandatory. This does not authenticate a native interpreter,
ELF loader or backing filesystem, or approve real credential admission.
"""
import argparse
import hashlib
import json
from pathlib import Path
import os
import shutil
import stat
import sys
import sysconfig

SCHEMA="zog-credential-v1-test-wheel-bundle-v2"
SOURCES={
 "host-install":"7fc1e23d15322f36d7e3ca36909bd878ff05972b",
 "station-access":"e8439184c48c6ebbc0ccaa72264a1be9d9a5bffb",
 "root-control":"7cea07336aacee09449597ac208ba5207ed2e51f",
 "host-identify":"4a176373ff4cb47a66a8ab1b5fd3d6ff01ff2a3b",
 "host-deploy":"e4aca5ae832b6a8bc02795db650ada9dfd1224c8",
 "box-control":"73d64fb8b643e27667ac719080a37913c008b5dd",
 "image-build":"1f07e83dbd80dacb9bed0d6494c697375f0e26cd",
 "network-register":"a271500f108af7db6dab2c8748af2f13f512f6e6",
 "archive-mirror":"cc9a6bfb2e94750fbf623c2a8bbe2255f9b347db",
}

def need(ok,msg):
    if not ok:raise ValueError(msg)

def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def raw(value):
    return (json.dumps(value,sort_keys=True,indent=2)+"\n").encode()

def rows(root, *, exclude=()):
    out={}
    for path in sorted(root.rglob("*")):
        name=path.relative_to(root).as_posix()
        if name in exclude:continue
        st=path.lstat()
        if stat.S_ISDIR(st.st_mode):continue
        need(stat.S_ISREG(st.st_mode) and st.st_nlink==1,"foreign bundle entry "+name)
        out[name]={"sha256":sha(path),"size":st.st_size}
    return out

def create(root,wheels,launcher,installed,revision,records):
    root.mkdir()
    (root/"wheels").mkdir()
    for p in sorted(wheels.glob("*.whl")):shutil.copyfile(p,root/"wheels"/p.name)
    need(len(list((root/"wheels").glob("*.whl")))>=8,"incomplete wheelhouse")
    shutil.copyfile(launcher,root/"launcher.py")
    shutil.copyfile(Path(__file__),root/"verify_bundle.py")
    shutil.copyfile(Path(__file__).with_name("disposable_credential_v1_runtime_audit.py"),root/"runtime_audit.py")
    report=json.loads(records.read_bytes())
    need(report["schema"]=="zog-disposable-installed-closure-v1" and report["pip_check"]=="No broken requirements found." and report["launcher_sha256"]==sha(root/"launcher.py"),"unverified installed closure")
    shutil.copyfile(records,root/"installed-records.json")
    # CI installed inventory is an observed reference only. Reproduce and
    # attest the destination separately; runner prefix/interpreter differ.
    from subprocess import check_output
    inventory=json.loads(check_output([str(installed/"bin/python"),"-I","-B","-c",r"""
import hashlib,json,os,stat,sys,sysconfig
from pathlib import Path
site=Path(sysconfig.get_path('purelib'))
entries={}
for p in sorted(site.rglob('*')):
    s=p.lstat()
    if stat.S_ISDIR(s.st_mode):continue
    assert stat.S_ISREG(s.st_mode) and s.st_nlink==1
    with p.open('rb') as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
    entries[p.relative_to(site).as_posix()]={'sha256':digest,'size':s.st_size,'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid}
exe=Path(sys.executable).resolve()
with exe.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
print(json.dumps({'python':sys.version,'soabi':sysconfig.get_config_var('SOABI'),'interpreter':str(exe),'interpreter_sha256':digest,'prefix':sys.prefix,'site_members':entries},sort_keys=True))
"""],text=True))
    (root/"runner-installed.json").write_bytes(raw(inventory))
    manifest={"schema":SCHEMA,"launcher_revision":revision,"sources":SOURCES,
              "runtime":"DISPOSABLE_SOURCE_TEST_ONLY","native_runtime_accepted":False,
              "production_activation_authorized":False,"files":rows(root)}
    (root/"manifest.json").write_bytes(raw(manifest))
    print("BUNDLE_MANIFEST_SHA256",sha(root/"manifest.json"))
    print("WHEEL_COUNT",len(list((root/"wheels").glob("*.whl"))))

def verify(root,expected):
    need(len(expected)==64 and all(c in "0123456789abcdef" for c in expected),"independent manifest SHA required")
    p=root/"manifest.json"
    need(p.is_file() and not p.is_symlink() and sha(p)==expected,"manifest digest differs")
    v=json.loads(p.read_bytes())
    need(set(v)=={"schema","launcher_revision","sources","runtime","native_runtime_accepted",
                 "production_activation_authorized","files"} and v["schema"]==SCHEMA
         and v["sources"]==SOURCES and v["runtime"]=="DISPOSABLE_SOURCE_TEST_ONLY"
         and v["native_runtime_accepted"] is False and v["production_activation_authorized"] is False,
         "foreign or elevated bundle")
    need(rows(root,exclude=("manifest.json",))==v["files"],"bundle inventory differs")
    need({"launcher.py","verify_bundle.py","runner-installed.json","runtime_audit.py","installed-records.json"}<=set(v["files"])
         and all(n in ("launcher.py","verify_bundle.py","runner-installed.json","runtime_audit.py","installed-records.json")
                 or n.startswith("wheels/") and n.endswith(".whl") and n.count("/")==1
                 for n in v["files"]),"unexpected bundle payload")
    print("VERIFIED_DISPOSABLE_WHEEL_BUNDLE",expected)

def main():
    p=argparse.ArgumentParser()
    sub=p.add_subparsers(dest="command",required=True)
    c=sub.add_parser("create")
    for n in ("root","wheels","launcher","installed"):c.add_argument(n,type=Path)
    c.add_argument("revision")
    c.add_argument("records",type=Path)
    v=sub.add_parser("verify");v.add_argument("root",type=Path);v.add_argument("manifest_sha256")
    a=p.parse_args()
    if a.command=="create":create(a.root,a.wheels,a.launcher,a.installed,a.revision,a.records)
    else:verify(a.root,a.manifest_sha256)
if __name__=="__main__":main()
