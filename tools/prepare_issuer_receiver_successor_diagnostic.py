"""Exact private successor artifact diagnostic fixture and closed v2 manifest.

Use reviewed standalone verifier with trusted OS Python. No target imports,
no actual runtime construction, no signer, no authority. Synthetic interpreter
is deliberately unusable. Native owner must separately assemble the real
protected capsule and independently approve its complete inventory.
"""
import argparse
import io
import json
import os
from pathlib import Path
import tarfile
import zipfile
import verify_issuer_receiver_successor_capsule as v

ZIP_SHA="53656bbba72eb62773d18cc3a2565e1f3a9dee929037d77e81aeb2bc3866968c"
TAR_SHA="f4a2c6021f3a996c1af31e3f63881150da9f5b8f8d956e9baa6a5de424bd4264"

def put(root,name,data,mode=0o644):
    name=v.relative(name)
    path=root/name
    path.parent.mkdir(parents=True,exist_ok=True)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:f.write(data)
    path.chmod(mode)

def prepare(artifact,parent):
    v.need(os.geteuid()==0,"root-owned disposable diagnostic only")
    raw=artifact.read_bytes()
    v.need(v.sha(raw)==ZIP_SHA,"wrong original artifact ZIP")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        v.need(set(z.namelist())=={"receiver-wheel-closure.tar.gz","wheel-inventory.json",
              "source-readback.json","summary-sha256.txt"} and len(z.infolist())==4,"artifact members differ")
        nested=z.read("receiver-wheel-closure.tar.gz")
    v.need(v.sha(nested)==TAR_SHA,"wrong original nested archive")
    parent.mkdir(mode=0o700)
    root=parent/"diagnostic-capsule";root.mkdir(mode=0o700)
    with tarfile.open(fileobj=io.BytesIO(nested),mode="r:gz") as tar:
        names=tar.getnames()
        v.need(len(names)==len(set(names)),"ambiguous tar member")
        def get(name):
            m=tar.getmember("package/"+name)
            v.need(m.isfile() and m.size<=v.MAX_BYTES,"foreign artifact member")
            return tar.extractfile(m).read()
        prefix="receiver-review-inputs/"
        desc=get(prefix+"wheels-for-v2-manifest.json")
        v.need(v.sha(desc)==v.EXACT_DESCRIPTOR_SHA256,"descriptor selection differs")
        descriptors=json.loads(desc,object_pairs_hook=v.unique)
        v.need(v.canonical(descriptors)==desc and len(descriptors)==25,"invalid descriptors")
        for wheel in descriptors:
            name=wheel["distribution"];archive=wheel["archive"]
            data=get(archive)
            v.need(v.sha(data)==wheel["sha256"]==v.EXACT_WHEEL_SHA256[name],"archive differs")
            put(root,archive,data)
            with zipfile.ZipFile(io.BytesIO(data)) as w:
                for item in w.infolist():
                    if item.is_dir():continue
                    p=v.relative(item.filename)
                    v.need((item.external_attr>>16)&0o170000 in (0,0o100000),"linked wheel entry")
                    dest=v.RELOCATION_DEST if name=="jmespath" and p==v.RELOCATION_MEMBER else v.SITE+"/"+p
                    put(root,dest,w.read(item),0o444 if dest==v.RELOCATION_DEST else 0o644)
            put(root,"evidence/"+name+".json",get(prefix+name+".json"))
        put(root,v.RELOCATION_RECEIPT,get("wheel-data-relocation-receipt.json"))
        put(root,"evidence/dependency-resolution.json",get(prefix+"dependency-resolution.json"))
    put(root,v.INTERPRETER,b"#!/bin/sh\nexit 91\n",0o755)
    trap=b"raise RuntimeError('DIAGNOSTIC ONLY - MUST NOT EXECUTE')\n"
    put(root,v.STDLIB+"/encodings/__init__.py",trap)
    put(root,v.STDLIB+"/importlib/__init__.py",trap)
    (root/v.STDLIB/"lib-dynload").mkdir()
    fd=v.open_absolute(str(root))
    try: inventory=v.inventory(fd)
    finally:os.close(fd)
    manifest=dict(schema=v.RELOCATION_SCHEMA,source_revisions=v.SOURCE,
                  dependency_resolution_sha256=v.EXACT_RESOLUTION_SHA256,
                  relocation_receipt_sha256=v.RELOCATION_RECEIPT_SHA,
                  interpreter=v.INTERPRETER,import_paths=v.PATHS,wheels=descriptors,files=inventory)
    raw=v.canonical(manifest)
    put(parent,"diagnostic-v2-manifest.json",raw,0o600)
    report=v.verify(str(root),raw,v.sha(raw))
    v.need(report["wheel_count"]==25 and report["installed_member_count"]==2907 and
           report["noninstalled_member_count"]==1,"unexpected reviewed closure")
    for k in ("target_interpreter_executed","receiver_imported","native_immutable_mount_verified","production_activation_authorized"):
        v.need(report[k] is False,"authority unexpectedly granted")
    put(parent,"diagnostic-v2-report.json",v.canonical(report),0o600)
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("artifact",type=Path);p.add_argument("new_diagnostic_directory",type=Path)
    a=p.parse_args()
    print(json.dumps(prepare(a.artifact,a.new_diagnostic_directory.resolve()),sort_keys=True))
if __name__=="__main__":main()
