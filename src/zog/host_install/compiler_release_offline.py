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
        n,row,members=audit_wheel(p);need(n not in observed,"duplicate archive");observed[n]=row
        if n in PROFILES[profile]:
            member=MODULES[n]
            record,=[k for k in members if k.endswith(".dist-info/RECORD")]
            reference=m["reference_installed"][n]
            need(member in members and reference["module"]=="venv/lib/python3.12/site-packages/"+member
                 and reference["module_sha256"]==sha(members[member])
                 and reference["record"]=="venv/lib/python3.12/site-packages/"+record
                 and re.fullmatch("[0-9a-f]{64}",reference["record_sha256"]),
                 "reference module or RECORD identity differs from archive")
    need(observed==m["wheels"] and {n:r["version"] for n,r in observed.items()}==versions(profile),"wheelhouse differs")
    return m

# The wheelhouse input is independently reviewed before use. Only its copied,
# hash-verified bytes are passed to pip. No source checkout or network resolver
# is used in the stage operation.
import stat

SERVICE="zog-certbot-seed-root.service"
STAGED_SCHEMA="zog-compiler-offline-stage-v1"
REVIEWED_STAGE_SCHEMA="zog-compiler-offline-reviewed-stage-v1"
# Exact separately audited package run. Never derive authority from a manifest
# presented by the caller, and never repin the historical Boot A verifier.
REVIEWED_RUN=46956947727
REVIEWED_PROFILES={
    "r5": ("zog-r5-recovery-controller-selection-v1",15645963101,
           "0ea4c813d3477f7e1c2a624ab1b0e5ae520f75227218a44cce0ebb9cff3b4093"),
    "fonts": ("zog-native-fonts-controller-selection-v1",15645708575,
              "0a41438614f246b085fa1938c04f2914d6a60441d1f2d6355c279c0dec3c76c4"),
}

def reviewed_verifier(profile):
    """Dispatch only to an independently installed fixed-profile verifier.

    The operator must establish the host-deploy installation's provenance
    separately. Importing a module is not proof of its installed byte identity.
    """
    need(profile in REVIEWED_PROFILES,"unknown compiler profile")
    if profile=="r5":
        from zog.host_deploy import r5_versioned_runtime as verifier
    else:
        from zog.host_deploy import native_fonts_versioned_runtime as verifier
    schema,_,digest=REVIEWED_PROFILES[profile]
    need(verifier.PROFILE==profile and verifier.SCHEMA==schema
         and verifier.CONTRACT=="zog-build-inherited-peer-v2"
         and verifier.WHEELHOUSE_MANIFEST_SHA256==digest
         and set(verifier.SELECTED_SOURCES)==set(PROFILES[profile])
         and all(verifier.SELECTED_SOURCES[role]["revision"]==revision
                 for role,revision in PROFILES[profile].items()),
         "installed independent compiler verifier does not match fixed profile")
    return verifier

def verify_reviewed_wheelhouse(profile,copy,manifest_sha256,manifest):
    """Use the independent verifier on the same private bytes passed to pip."""
    need(profile in REVIEWED_PROFILES,"unknown compiler profile")
    _,artifact,digest=REVIEWED_PROFILES[profile]
    need(manifest_sha256==digest,"manifest differs from independently selected package run")
    verifier=reviewed_verifier(profile)
    report=verifier.verify_wheelhouse(copy)
    need(type(report) is dict and report.get("profile")==profile
         and report.get("run_id")==REVIEWED_RUN and report.get("artifact_id")==artifact
         and report.get("manifest_sha256")==digest
         and report.get("sources")==manifest["sources"]==verifier.SELECTED_SOURCES
         and report.get("execution_authorized") is False
         and report.get("native_installed") is False
         and type(report.get("hashed_wheel_record_members")) is int
         and report["hashed_wheel_record_members"]==
             sum(row["record_members"]-1 for row in manifest["wheels"].values()),
         "independent wheelhouse report differs from fixed profile")
    return report

MAX_INPUT=512*1024*1024
MODULES={
    "root-control":"zog/root_control/build.py",
    "box-control":"zog/box_control/build_jobs.py",
    "image-build":"zog/image_build/box_control_adapter.py",
    "build-record":"zog/build_record/__init__.py",
}

def protected_bytes(path,limit=MAX_INPUT):
    path=Path(path)
    need(path.is_absolute() and ".." not in path.parts,"absolute protected input required")
    installer._safe_directory(Path("/"),path.parent)
    before=path.lstat()
    def identity(s):
        return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and
         before.st_uid==before.st_gid==0 and not before.st_mode&0o022 and
         0<before.st_size<=limit,"unsafe protected stage input")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        need(identity(os.fstat(stream.fileno()))==identity(before),"stage input replaced")
        data=stream.read(limit+1)
        need(len(data)==before.st_size and identity(os.fstat(stream.fileno()))==identity(before)==identity(path.lstat()),
             "stage input changed")
    return data

def snapshot_bundle(profile,bundle,expected,copy):
    bundle=Path(bundle)
    installer._safe_directory(Path("/"),bundle)
    installer._safe_directory(Path("/"),bundle/"wheels")
    need(set(p.name for p in bundle.iterdir())=={"manifest.json","wheels"},"foreign bundle object")
    raw=protected_bytes(bundle/"manifest.json",1024*1024)
    need(sha(raw)==expected,"independent manifest digest required")
    m=json.loads(raw)
    need(type(m["wheels"]) is dict and set(m["wheels"])==set(versions(profile)),"incomplete wheel set")
    files=[]
    for name,row in m["wheels"].items():
        filename=row["filename"]
        need(type(filename) is str and re.fullmatch(r"[A-Za-z0-9_.-]+\.whl",filename),"unsafe wheel filename")
        data=protected_bytes(bundle/"wheels"/filename)
        need(sha(data)==row["sha256"] and len(data)==row["size"],"wheel bytes differ")
        files.append(filename)
        installer._atomic(copy/"wheels"/filename,data,0o400)
    need(len(set(files))==len(files) and set(files)=={p.name for p in (bundle/"wheels").iterdir()},"foreign wheelhouse member")
    installer._atomic(copy/"manifest.json",raw,0o400)
    return verify(profile,copy,expected)

def run(args,*,capture=False):
    # An empty caller environment eliminates PYTHONPATH, virtualenv and pip
    # configuration overrides. PIP_CONFIG_FILE prevents even global configs.
    env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":"/root","PIP_CONFIG_FILE":"/dev/null"}
    result=subprocess.run([str(a) for a in args],check=True,env=env,cwd="/",
                          stdin=subprocess.DEVNULL,timeout=300,
                          capture_output=capture,text=capture)
    return result.stdout if capture else None

def read_record(site,record,runtime):
    raw=record.read_bytes(); seen={}
    for name,h,size in csv.reader(io.StringIO(raw.decode("utf8"))):
        need(name not in seen,"duplicate installed RECORD member")
        p=site/name
        need(not Path(name).is_absolute() and p.resolve().is_relative_to(runtime)
             and p.is_file() and not p.is_symlink(),"foreign installed RECORD path")
        data=p.read_bytes()
        if name==record.relative_to(site).as_posix():
            need(h==size=="","installed RECORD self hash")
        else:
            need(h=="sha256="+base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")
                 and size==str(len(data)),"installed RECORD bytes differ")
        seen[name]=p.resolve()
    return raw,seen

def install_wheels(profile,runtime,python,bundle,manifest,*,probe_dir):
    """Fresh final-prefix interpreter only; no generated path rewriting."""
    venv=runtime/"venv"
    run([python,"-I","-B","-m","venv","--copies",venv])
    installer._normalize_new_venv(venv)
    executable=venv/"bin/python"
    site=venv/"lib/python3.12/site-packages"
    need(executable.is_file() and not executable.is_symlink() and site.is_dir(),"missing staged Python 3.12")
    need("include-system-site-packages = false" in (venv/"pyvenv.cfg").read_text().splitlines(),"ambient site packages enabled")
    need(sha(executable.read_bytes())==sha(Path(python).resolve().read_bytes()),"fresh venv interpreter differs")
    installer._inventory(Path("/"),runtime)
    baseline={p.name for p in site.glob("*.dist-info")}
    need(all(n.startswith("pip-") for n in baseline) and len(baseline)==1,"unexpected venv bootstrap distribution")
    need(not list(site.glob("*.pth")) and not (site/"sitecustomize.py").exists() and not (site/"usercustomize.py").exists(),"ambient bootstrap import hook")
    wheel_files=[bundle/"wheels"/row["filename"] for row in manifest["wheels"].values()]
    run([executable,"-I","-B","-m","pip","--isolated","--disable-pip-version-check","install",
         "--no-index","--no-deps","--no-compile","--no-cache-dir",*wheel_files])
    selected={};owned=set()
    for name,row in manifest["wheels"].items():
        actual,measured,members=audit_wheel(bundle/"wheels"/row["filename"])
        need(actual==name and measured==row,"wheel changed during install")
        old_record,=[n for n in members if n.endswith(".dist-info/RECORD")]
        record=site/old_record
        raw,entries=read_record(site,record,runtime)
        need(not owned.intersection(entries.values()),"overlapping installed wheel owners")
        owned.update(entries.values())
        for member,data in members.items():
            if member==old_record:continue
            need(member in entries and (site/member).read_bytes()==data,"installed original wheel member differs")
        selected[name]={"record":record.relative_to(runtime).as_posix(),"record_sha256":sha(raw),"record_members":len(entries)}
        if name in MODULES:
            member=MODULES[name]
            need(member in members and member in entries,"critical module not owned by selected archive")
            selected[name].update(module=(site/member).relative_to(runtime).as_posix(),module_sha256=sha(members[member]))
    need({p.name for p in site.glob("*.dist-info")}==baseline|{Path(v["record"]).parent.name for v in selected.values()},"unexpected installed distribution")
    # All namespace files must be owned by the selected RECORDs, including
    # Build Record; ambient editable checkouts and stale pyc cannot satisfy it.
    for package in (site/"zog",site/"dbus_next"):
        need(package.is_dir() and not package.is_symlink(),"missing installed package")
        for p in package.rglob("*"):
            need(not p.is_symlink() and (p.is_dir() or p.resolve() in owned),"unexpected namespace member")
    need(not list(site.glob("*.pth")) and not (site/"sitecustomize.py").exists() and not (site/"usercustomize.py").exists(),"unexpected import hook")
    installer._inventory(Path("/"),runtime)
    run([executable,"-I","-B","-m","pip","--isolated","--disable-pip-version-check","check"])
    probe=r"""
import importlib,importlib.metadata as md,json,sys,sysconfig
from pathlib import Path
prefix=Path(sys.argv[1]);site=prefix/"lib/python3.12/site-packages"
assert sys.version_info[:2]==(3,12) and Path(sys.prefix)==prefix
assert Path(sys.executable)==prefix/"bin/python"
assert sys.flags.isolated and sys.flags.dont_write_bytecode
assert Path(sysconfig.get_path("purelib"))==site
stdlib={Path(sysconfig.get_path(k)) for k in ("stdlib","platstdlib")}
stdlib.update({Path(sys.base_prefix)/"lib/python3.12",Path(sys.base_prefix)/"lib64/python3.12"})
allowed=stdlib|{p/"lib-dynload" for p in stdlib}|{p.parent/"python312.zip" for p in stdlib}|{site}
assert all(p and Path(p) in allowed for p in sys.path),sys.path
roles=json.loads(sys.argv[2]);origins={}
for role,row in roles.items():
    assert md.version(role)==row["version"]
    if "module" in row:
        module=row["module"].split("site-packages/",1)[1].removesuffix(".py").replace("/",".").removesuffix(".__init__")
        mod=importlib.import_module(module)
        assert Path(mod.__file__)==prefix.parent/row["module"]
        origins[role]=mod.__file__
from zog.root_control.build import authenticated_build_peer
assert authenticated_build_peer((0,0))==(0,0)
import zog.image_build.remote_operations
fixture_record=None
if "build-record" in roles:
    from zog.image_build.provenance import Provenance,_library
    import zog.build_record as br
    assert _library() is br and br.__version__=="0.8.2"
    scratch=Path(sys.argv[3]);pin=scratch/"pin.py"
    pin.write_text(repr(dict(schema=1,date="2026-10-01",packages={})))
    desc=Provenance.capture_pin(scratch/"state",pin,repository="fixture:catalogue",revision="1"*40,repository_path="pins/fixture.py")
    provenance=Provenance(scratch/"state",host_id="fixture-host",project_id="fixture-project",pin=desc)
    assert provenance.library is br and provenance.configuration()["pin"]==desc
    assert (scratch/"state/image-build/build-record/records").is_dir()
    record=br.make_record("source-selection",dict(package="fixture",pin=desc,
        upstream=[{"repository":"fixture:catalogue","revision":"1"*40}],
        archives=[dict(name="fixture-pin",digest=desc["digest"],size=len(pin.read_bytes()))]),
        gaps=["disposable stage probe only"])
    fixture_record=provenance.store.put(record)
    assert provenance.store.get(fixture_record)==record and br.record_id(record)==fixture_record
print(json.dumps(dict(executable=sys.executable,prefix=sys.prefix,sys_path=sys.path,origins=origins,
                      provenance_fixture="build-record" in roles,fixture_record_id=fixture_record),sort_keys=True))
"""
    roles={name:{**selected[name],"version":row["version"]} for name,row in manifest["wheels"].items()}
    probe_result=json.loads(run([executable,"-I","-B","-c",probe,venv,json.dumps(roles),probe_dir],capture=True))
    launcher=venv/"bin/root-control"
    body=launcher.read_bytes()
    need(launcher.is_file() and not launcher.is_symlink() and launcher.stat().st_mode&0o100
         and body.splitlines()[0] in {b"#!"+os.fsencode(venv/"bin/python"),b"#!"+os.fsencode(venv/"bin/python3.12")},"launcher does not bind final interpreter")
    (runtime/"bin").mkdir(mode=0o700)
    shutil.copy2(launcher,runtime/"bin/root-control",follow_symlinks=False)
    return {"installed":selected,"probe":probe_result,"launcher_sha256":sha(body),
            "interpreter_sha256":sha(executable.read_bytes())}

def stage(profile,release,bundle,manifest_sha256,*,python,python_sha256,
          unit_template,unit_sha256,dropins_directory,dropins_sha256,root=Path("/"),
          runner=subprocess.run, reviewed=False):
    """Install reviewed offline input into a fresh final directory, inert.

    Failure keeps the incomplete release untouched. Never retry that ID or
    reuse a rollback receipt. Selection still requires independent native
    verifier review of the final tree and the actual preserved predecessor.
    """
    root=installer._require_root(root)
    installer._check_id(release)
    need(os.geteuid()==os.getegid()==0,"root-owned staging required")
    need(profile in PROFILES,"unknown compiler profile")
    need(type(reviewed) is bool,"explicit reviewed stage mode required")
    if reviewed:
        need(manifest_sha256==REVIEWED_PROFILES[profile][2],
             "manifest differs from independently selected package run")
    for digest in (manifest_sha256,python_sha256,unit_sha256,dropins_sha256):
        need(type(digest) is str and re.fullmatch("[0-9a-f]{64}",digest),"independent SHA256 required")
    python=Path(python)
    if root==Path("/"):
        need(python==Path("/usr/bin/python3.12"),"selected OS Python 3.12 required")
    need(python.is_absolute(),"absolute OS interpreter required")
    installer._safe_directory(Path("/"),python.parent)
    real=python.resolve(strict=True)
    need(sha(protected_bytes(real))==python_sha256,"trusted OS interpreter bytes differ")
    unit=protected_bytes(Path(unit_template),1024*1024)
    need(sha(unit)==unit_sha256,"reviewed unit bytes differ")
    expected=b"ExecStart="+os.fsencode(installer.VERSIONS/release/"bin/root-control")
    need(unit.count(b"ExecStart=")==1 and expected in unit.splitlines() and b"[Install]" not in unit,
         "candidate unit must pin exact release launcher")
    source_dropins=Path(dropins_directory)
    installer._safe_directory(Path("/"),source_dropins)
    dropins=installer._dropins(Path("/"),source_dropins)
    need(sha(canonical(dropins))==dropins_sha256,"reviewed drop-in composition differs")
    dropin_bytes={row["name"]:protected_bytes(source_dropins/row["name"],1024*1024) for row in dropins}
    need(all(sha(dropin_bytes[row["name"]])==row["sha256"] for row in dropins),"drop-in bytes changed")
    with installer._lock(root):
        installer._inactive(root,SERVICE,runner)
        versions_dir=installer.host_path(root,installer.VERSIONS)
        installer._safe_directory(root,versions_dir,create=True)
        dest=versions_dir/release
        rollback=installer.host_path(root,installer.BACKUPS/release)
        need(not dest.exists() and not dest.is_symlink() and not rollback.exists() and not rollback.is_symlink(),
             "release or rollback already exists; select a fresh ID")
        with tempfile.TemporaryDirectory(prefix=".offline-input-",dir=installer.host_path(root,installer.BACKUPS)) as temp:
            private=Path(temp);copy=private/"bundle";copy.mkdir(mode=0o700);(copy/"wheels").mkdir(mode=0o700)
            manifest=snapshot_bundle(profile,Path(bundle),manifest_sha256,copy)
            independent=(verify_reviewed_wheelhouse(profile,copy,manifest_sha256,manifest)
                         if reviewed else None)
            need(release!=manifest["reference_release_id"],"CI reference release ID cannot be staged natively")
            need(sha(protected_bytes(real))==python_sha256 and python.resolve(strict=True)==real,"OS interpreter changed")
            dest.mkdir(mode=0o700)
            installer._fsync_directory(versions_dir)
            probe_dir=private/"probe";probe_dir.mkdir(mode=0o700)
            measured=install_wheels(profile,dest,python,copy,manifest,probe_dir=probe_dir)
            need(measured["interpreter_sha256"]==python_sha256 and
                 sha(protected_bytes(real))==python_sha256 and python.resolve(strict=True)==real,"staged or OS interpreter differs")
            unit_dir=dest/"systemd";unit_dir.mkdir(mode=0o700)
            installer._atomic(unit_dir/SERVICE,unit,0o644)
            staged=unit_dir/(SERVICE+".d");staged.mkdir(mode=0o700)
            for row in dropins:
                installer._atomic(staged/row["name"],dropin_bytes[row["name"]],row["mode"])
            installer._dropin_names(root,staged,dropins)
            installer._inactive(root,SERVICE,runner)
            installer._inventory(root,dest)
            report=dict(schema=REVIEWED_STAGE_SCHEMA if reviewed else STAGED_SCHEMA,
                        profile=profile,release_id=release,service=SERVICE,
                        manifest_sha256=manifest_sha256,sources=manifest["sources"],wheels=manifest["wheels"],
                        unit_sha256=unit_sha256,dropins=dropins,**measured,
                        installed_selection_reviewed=False,execution_authorized=False,
                        requires_actual_predecessor_receipt=True)
            if reviewed:
                need(verify_reviewed_wheelhouse(profile,copy,manifest_sha256,manifest)==independent,
                     "independent wheelhouse evidence changed during stage")
                report["independent_wheelhouse"]=independent
            # The receipt is part of the complete tree, so its digest does
            # not recursively include the tree hash. Return the latter
            # separately for independent verifier capture.
            installer._sync_preservation_tree(dest)
            installer._atomic(dest/"offline-stage.json",canonical(report),0o400)
            installer._fsync_directory(versions_dir)
            return {**report,"stage_receipt_sha256":sha(canonical(report)),
                    "installed_tree_sha256":installer._inventory(root,dest)}

def read_reviewed_stage(profile,release,receipt_sha256,tree_sha256,*,root=Path("/")):
    """Read an independently approved stage receipt and actual complete tree.

    Caller must hold the installer lock and exclude other privileged writers
    through the subsequent operation. Both digests are external approvals,
    not values inferred from the on-disk receipt. This does not verify the
    active service or predecessor and cannot authorize selection by itself.
    """
    root=installer._require_root(root)
    installer._check_id(release)
    need(profile in REVIEWED_PROFILES,"unknown compiler profile")
    for digest in (receipt_sha256,tree_sha256):
        need(type(digest) is str and re.fullmatch("[0-9a-f]{64}",digest),
             "independently approved stage and tree digests required")
    dest=installer.host_path(root,installer.VERSIONS/release)
    raw=installer._regular(root,dest/"offline-stage.json")
    need(sha(raw)==receipt_sha256,"stage receipt differs from approved bytes")
    report=json.loads(raw)
    need(type(report) is dict and canonical(report)==raw
         and report.get("schema")==REVIEWED_STAGE_SCHEMA
         and report.get("profile")==profile and report.get("release_id")==release
         and report.get("service")==SERVICE
         and report.get("manifest_sha256")==REVIEWED_PROFILES[profile][2]
         and report.get("installed_selection_reviewed") is False
         and report.get("execution_authorized") is False
         and report.get("requires_actual_predecessor_receipt") is True,
         "foreign or unreviewed offline stage receipt")
    verifier=reviewed_verifier(profile)
    independent=report["independent_wheelhouse"]
    need(type(independent) is dict and independent.get("profile")==profile
         and independent.get("run_id")==REVIEWED_RUN
         and independent.get("artifact_id")==REVIEWED_PROFILES[profile][1]
         and independent.get("manifest_sha256")==report["manifest_sha256"]
         and independent.get("sources")==report["sources"]==verifier.SELECTED_SOURCES
         and independent.get("execution_authorized") is False
         and independent.get("native_installed") is False
         and set(report["installed"])==set(versions(profile))
         and set(report["wheels"])==set(versions(profile)),
         "foreign independent stage evidence")
    need(installer._inventory(root,dest)==tree_sha256,
         "staged complete runtime tree differs from approval")
    need(installer._regular(root,dest/"offline-stage.json")==raw,
         "stage receipt changed during readback")
    return report


def main(argv=None):
    p=argparse.ArgumentParser(description="Stage a verified offline compiler release, without selecting or starting it")
    p.add_argument("profile",choices=PROFILES);p.add_argument("release");p.add_argument("--bundle",required=True,type=Path)
    p.add_argument("--reviewed-wheelhouse",action="store_true",
                   help="Require fixed host-deploy verifier and independently pinned package run")
    p.add_argument("--manifest-sha256",required=True);p.add_argument("--python",default="/usr/bin/python3.12")
    p.add_argument("--python-sha256",required=True)
    p.add_argument("--unit-template",required=True,type=Path);p.add_argument("--unit-sha256",required=True)
    p.add_argument("--dropins-directory",required=True,type=Path);p.add_argument("--dropins-sha256",required=True)
    a=p.parse_args(argv)
    print(json.dumps(stage(a.profile,a.release,a.bundle,a.manifest_sha256,python=a.python,
                          python_sha256=a.python_sha256,unit_template=a.unit_template,
                          unit_sha256=a.unit_sha256,dropins_directory=a.dropins_directory,
                          dropins_sha256=a.dropins_sha256,
                          reviewed=a.reviewed_wheelhouse),sort_keys=True))

if __name__=="__main__":main()
