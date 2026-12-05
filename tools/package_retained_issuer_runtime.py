"""Build and audit offline ordinary wheels for reviewed retained issuer.

CI reference only. No installation, identity allocation, service mutation or
migration on a live Host. Native installation must be separately authorized.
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
import subprocess
import sys
import tempfile
import tarfile
import zipfile

PINS={
 "host-install":"9b9d67298b0c06a29d27b5b7410383e846fdd496",
 "host-discover":"438bb74c7ea883bcdbd7dfae60891a5964dbc420",
 "host-identify":"3fd8bd0bf6ae53a2b9f9214b2eac7f2eb2a492f9",
 "box-control":"8249715708c6ef8a1fd30a3fb529b4034ffffe25",
 "image-build":"5ec60e967b4d3005a0db13666ea5e3dbd2d4255f",
}
VERSIONS={"host-install":"0.14.9","host-discover":"0.4.14","host-identify":"0.3.5",
          "box-control":"0.1.0","image-build":"0.2.0.dev5"}
SCRIPTS={
 "host-install-nonresident-retained":"zog.host_install.nonresident_retained_install:main",
 "host-install-retained-migration":"zog.host_install.retained_migration_live:main",
 "host-install":"zog.host_install.cli:main",
 "host-discover":"zog.host_discover.daemon:main",
 "host-discover-supervisor":"zog.host_discover.supervisor:main",
}
SCHEMA="zog-retained-issuer-offline-wheelhouse-v1"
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
def build(companions,out):
    need(sys.version_info[:2]==(3,12),"selected AL2023 Python 3.12 required")
    out.mkdir();wheelhouse=out/"wheels";wheelhouse.mkdir()
    sources={}
    with tempfile.TemporaryDirectory() as tmp:
        for name,pin in PINS.items():
            checkout=companions/name
            need(git(checkout,"rev-parse","HEAD").decode().strip()==pin,"wrong exact source")
            need(not git(checkout,"status","--porcelain=v1","--untracked-files=all"),"dirty source")
            raw=git(checkout,"archive","--format=tar",pin);src=Path(tmp)/name;src.mkdir()
            with tarfile.open(fileobj=io.BytesIO(raw)) as tar:tar.extractall(src,filter="data")
            project=src/"box-control" if name=="box-control" else src
            subprocess.run([sys.executable,"-m","pip","wheel","--no-deps","--no-build-isolation",
                            "-w",str(wheelhouse),str(project)],check=True)
            sources[name]={"revision":pin,"git_archive_sha256":sha(raw)}
        first_party={}
        for p in wheelhouse.glob("*.whl"):
            name,row,members=audit_wheel(p);need(name in PINS and row["version"]==VERSIONS[name],"wrong component wheel")
            tree=Path(tmp)/name/("box-control/src" if name=="box-control" else "src")
            prefix="zog/"+name.replace("-","_")+"/"
            expected={str(p.relative_to(tree)):p.read_bytes() for p in (tree/prefix).rglob("*.py")}
            need(expected and {n:b for n,b in members.items() if n.startswith(prefix) and n.endswith(".py")}==expected,"wheel/source bytes differ")
            first_party[name]=p
        need(set(first_party)==set(PINS),"incomplete first-party tuple")
        # Resolve only from these exact local first-party archives and binary
        # external dependencies. Retained actual archive hashes freeze output.
        subprocess.run([sys.executable,"-m","pip","download","--only-binary=:all:",
                        "--dest",str(wheelhouse),"--find-links",str(wheelhouse),
                        *map(str,first_party.values())],check=True)
    wheels={}
    for p in sorted(wheelhouse.glob("*.whl")):
        n,row,_=audit_wheel(p);need(n not in wheels,"duplicate wheel identity");wheels[n]=row
    need(all(wheels[n]["version"]==VERSIONS[n] for n in PINS),"resolved different first party")
    runtime=Path("/var/lib/zog-retained-issuer-disposable-runtime")
    need(not runtime.exists(),"fresh disposable runtime required")
    subprocess.run([sys.executable,"-m","venv","--copies",str(runtime)],check=True)
    python=runtime/"bin/python"
    subprocess.run([str(python),"-m","pip","install","--no-index","--no-deps","--no-compile",
                    *map(str,sorted(wheelhouse.glob("*.whl")))],check=True)
    subprocess.run([str(python),"-m","pip","check"],check=True)
    probe=r"""
import importlib.metadata as md,hashlib,json,os,sys
from pathlib import Path
scripts=json.loads(sys.argv[1])
found={}
for name,entry in scripts.items():
    eps=list(md.entry_points().select(group="console_scripts",name=name))
    assert len(eps)==1 and eps[0].value==entry
    assert callable(eps[0].load())
    path=Path(sys.prefix)/"bin"/name
    b=path.read_bytes()
    assert path.is_file() and not path.is_symlink() and os.access(path,os.X_OK)
    assert b.startswith(b"#!"+os.fsencode(sys.prefix)+b"/bin/python")
    found[name]={"entrypoint":entry,"sha256":hashlib.sha256(b).hexdigest(),"size":len(b)}
print(json.dumps(found,sort_keys=True))
"""
    scripts=json.loads(subprocess.check_output([str(python),"-I","-B","-c",probe,json.dumps(SCRIPTS)]))
    records={}
    for p in sorted(runtime.glob("lib/python3.12/site-packages/*.dist-info/RECORD")):
        raw=p.read_bytes(); seen=set()
        for name,h,size in csv.reader(io.StringIO(raw.decode("utf8"))):
            f=(p.parent.parent/name).resolve()
            need(f.is_relative_to(runtime) and f.is_file() and name not in seen,"foreign installed RECORD path")
            seen.add(name)
            if not h:need(not size,"invalid unhashed installed row");continue
            b=f.read_bytes();expected="sha256="+base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip("=")
            need(h==expected and size==str(len(b)),"installed RECORD differs")
        records[p.relative_to(runtime).as_posix()]={"sha256":sha(raw),"size":len(raw),"members":len(seen)}
    manifest={"schema":SCHEMA,"sources":sources,"wheels":wheels,
              "reference_python":subprocess.check_output([str(python),"--version"],text=True).strip(),
              "reference_interpreter_sha256":sha(python.read_bytes()),"reference_prefix":str(runtime),
              "reference_launchers":scripts,"reference_installed_records":records,
              "native_installed":False,"migration_authorized":False,"execution_authorized":False}
    (out/"manifest.json").write_bytes(canonical(manifest))
    verify(out,sha(canonical(manifest)))
    print("RETAINED_ISSUER_BUNDLE",sha(canonical(manifest)),len(wheels),json.dumps(manifest,sort_keys=True),flush=True)
def verify(root,expected):
    raw=(root/"manifest.json").read_bytes();need(sha(raw)==expected,"external manifest digest differs")
    m=json.loads(raw);need(canonical(m)==raw and m["schema"]==SCHEMA and
        all(m[k] is False for k in ("native_installed","migration_authorized","execution_authorized")),"invalid manifest")
    need(set(m["sources"])==set(PINS) and all(m["sources"][n]["revision"]==p for n,p in PINS.items()),"wrong source selection")
    observed={}
    for p in sorted((root/"wheels").iterdir()):
        need(p.is_file() and not p.is_symlink() and p.suffix==".whl","foreign wheel object")
        n,row,_=audit_wheel(p);need(n not in observed,"duplicate archive");observed[n]=row
    need(observed==m["wheels"] and all(observed[n]["version"]==VERSIONS[n] for n in PINS),"wheelhouse differs")
    return m
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("build","verify"));p.add_argument("bundle",type=Path)
    p.add_argument("--companions",type=Path);p.add_argument("--manifest-sha256")
    a=p.parse_args()
    if a.action=="build":build(a.companions.resolve(),a.bundle.resolve())
    else:
        verify(a.bundle.resolve(),a.manifest_sha256)
        print("VERIFIED_OFFLINE_RETAINED_ISSUER_BUNDLE")
if __name__=="__main__":main()
