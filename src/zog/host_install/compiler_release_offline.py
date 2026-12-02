"""Shared closed compiler wheelhouse and final-prefix staging contract."""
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
from . import compiler_controller_versioned_install as installer

PROFILES = {
    "r5": {
        "root-control": "37dec2d88e48dd35ed7fe8faf7052a698261a83a",
        "box-control": "52699d3a4e495c96be2c5aa3eb3508fd111fb9b9",
        "image-build": "3451012aa81f0630b2326035613f2e55df0a2c7d"
    },
    "fonts": {
        "build-record": "a866c9c4b0dd385045f00ce2de7d809f5b67c104",
        "root-control": "4d1e3c0e18f9474f328d13fadb0688d8a63898a4",
        "box-control": "b5903779e72ea852a125a268dcd35189339dc4ae",
        "image-build": "1d73b01f22d6b8e4cd4e523140497016595ff5c9"
    }
}
VERSIONS={"root-control":"0.1.0","box-control":"0.1.0","image-build":"0.2.0.dev5","dbus-next":"0.2.3"}
SCHEMA="zog-compiler-release-wheelhouse-v1"
def versions(profile):
    return {**VERSIONS, **({"build-record":"0.8.2"} if profile=="fonts" else {})}
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(o):return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def git(path,*args):
    return subprocess.check_output(["git","-C",str(path),*args])
def audit_wheel(p):
    raw=p.read_bytes()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        members={}; seen_names=set(); total=0
        for i in z.infolist():
            n=i.filename.rstrip("/")
            need(n and not n.startswith("/") and "\\" not in n and
                 all(x not in ("",".","..") for x in n.split("/")) and n not in seen_names and
                 (i.external_attr>>16)&0o170000 in (0,0o100000,0o040000),"unsafe wheel member")
            seen_names.add(n)
            need(not any(part.endswith(".data") or part=="__pycache__" for part in n.split("/")) and not n.endswith((".pth",".pyc",".pyo")) and n.rsplit("/",1)[-1] not in ("sitecustomize.py","usercustomize.py") and not i.flag_bits & 1,"unsupported wheel install hook or relocation")
            if i.is_dir():continue
            total+=i.file_size
            need(total<=512*1024*1024 and len(members)<20000,"wheel expansion exceeds bound")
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

def verify(profile,root,expected):
    raw=(root/"manifest.json").read_bytes();need(sha(raw)==expected,"independent manifest digest required")
    m=json.loads(raw)
    need(set(m)=={"schema","profile","reference_release_id","sources","wheels","reference_installed","reference_launcher_sha256","reference_interpreter_sha256","reference_runtime_tree_sha256","native_installed","selection_approved","execution_authorized","requires_actual_predecessor_receipt","matching_independent_verifier_required"} and canonical(m)==raw and m["schema"]==SCHEMA and m["profile"]==profile and
         all(m[k] is False for k in ("native_installed","selection_approved","execution_authorized")) and
         m["requires_actual_predecessor_receipt"] is True and m["matching_independent_verifier_required"] is True,"foreign manifest")
    need(set(m["sources"])==set(PROFILES[profile]) and all(m["sources"][n]["revision"]==r for n,r in PROFILES[profile].items()),"foreign source")
    need(all(set(row)=={"revision","source_tree_sha256"} and re.fullmatch("[0-9a-f]{64}",row["source_tree_sha256"]) for row in m["sources"].values()),"invalid source inventory")
    need(set(m["reference_installed"])==set(PROFILES[profile]),"missing reference installed component")
    need(set(p.name for p in root.iterdir())=={"manifest.json","wheels"},"foreign bundle object")
    observed={}
    for p in sorted((root/"wheels").iterdir()):
        need(p.is_file() and not p.is_symlink() and p.suffix==".whl","foreign wheel object")
        n,row,_=audit_wheel(p);need(n not in observed,"duplicate archive");observed[n]=row
    need(observed==m["wheels"] and {n:r["version"] for n,r in observed.items()}==versions(profile),"wheelhouse differs")
    return m
