"""Task 31 disposable AL2023 staging only: no unit or journal operations."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

PINS = {
    "host-deploy": "8c8befca069127006692ab08d25efa7b61b402c9",
    "root-control": "4d1e3c0e18f9474f328d13fadb0688d8a63898a4",
    "box-control": "b5903779e72ea852a125a268dcd35189339dc4ae",
    "image-build": "50698663f3ffc7058c85748a455df1531cfd0355",
    "host-install": "d825240aeb42c655d1a29b4576c16d01d867415e",
}
def run(*args, **kw):
    try:
        return subprocess.run([str(a) for a in args], check=True, **kw)
    except subprocess.CalledProcessError as exc:
        # Captured child diagnostics must survive a failed staging assertion.
        for label, value in (("stdout", exc.stdout), ("stderr", exc.stderr)):
            if value:
                print("GATEWAY_STAGE_CHILD_" + label.upper(), value, file=sys.stderr, flush=True)
        raise
def sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()
def inventory(root):
    rows = []
    for p in sorted(root.rglob("*")):
        s = p.lstat()
        assert s.st_uid == s.st_gid == 0, p
        row = dict(path=str(p.relative_to(root)), mode=stat.S_IMODE(s.st_mode), uid=s.st_uid, gid=s.st_gid)
        if p.is_symlink():
            target = os.readlink(p)
            assert not os.path.isabs(target) and p.resolve(strict=True).is_relative_to(root), p
            row.update(kind="link", target=target)
        elif stat.S_ISREG(s.st_mode):
            assert s.st_nlink == 1 and not s.st_mode & 0o022, p
            row.update(kind="file", sha256=sha(p), size=s.st_size)
        elif stat.S_ISDIR(s.st_mode):
            assert not s.st_mode & 0o022, p
            row.update(kind="directory")
        else:
            raise RuntimeError(str(p))
        rows.append(row)
    return rows
VERIFY = r"""
import base64,hashlib,importlib.metadata as m,json,pathlib,sys,sysconfig
p=pathlib.Path(sys.prefix).resolve()
assert sys.prefix!=sys.base_prefix and sys.flags.isolated and sys.dont_write_bytecode, (sys.prefix,sys.base_prefix,sys.flags)
assert 'include-system-site-packages = false' in (p/'pyvenv.cfg').read_text().lower(), 'system site-packages enabled'
from zog.host_deploy.gateway import consumer,generic_pipeline,trusted_host_submission,graphics_operation_send_intent
from zog.root_control import task_c_trusted_host as journal
from zog.host_install import task_c_journal_directory
modules=(consumer,generic_pipeline,trusted_host_submission,graphics_operation_send_intent,journal,task_c_journal_directory)
assert all(pathlib.Path(x.__file__).resolve().is_relative_to(p) for x in modules), [(x.__name__,x.__file__) for x in modules]
assert journal.DEFAULT_DIRECTORY=='/var/lib/zog-task-c/operations'
assert callable(journal.LocalTaskCJournal.inspect)
records={}
claimed=set()
record_origins={}
aliases=[]
for d in m.distributions():
    name=d.metadata['Name'].lower().replace('_','-')
    entries=d.files
    assert entries, ('missing installed RECORD',name)
    record_entries=[e for e in entries if str(e).endswith('.dist-info/RECORD')]
    assert len(record_entries)==1, ('missing or ambiguous RECORD',name)
    record_path=pathlib.Path(d.locate_file(record_entries[0])).resolve(strict=True)
    assert record_path.is_relative_to(p) and record_path.is_file(), ('foreign RECORD',name,str(record_path))
    if name in record_origins:
        # Amazon Linux may expose one physical dist-info through lib and lib64.
        # Only the identical canonical RECORD may be encountered twice.
        assert record_origins[name]==record_path, ('distinct distributions share name',name,str(record_origins[name]),str(record_path))
        aliases.append((name,str(d.locate_file(record_entries[0])),str(record_path)))
        continue
    assert record_path not in record_origins.values(), ('shared RECORD between distributions',name,str(record_path))
    record_origins[name]=record_path
    files=[]
    for e in entries:
        f=pathlib.Path(d.locate_file(e)).resolve(strict=True)
        assert f.is_relative_to(p) and f.is_file() and f not in claimed,(name,str(e),str(f))
        claimed.add(f)
        b=f.read_bytes()
        digest=hashlib.sha256(b)
        if e.hash is None:
            assert f.name=='RECORD' and e.size is None,f
        else:
            assert e.hash.mode=='sha256' and e.hash.value==base64.urlsafe_b64encode(digest.digest()).decode().rstrip('=') and e.size==len(b),f
        files.append({'path':str(f.relative_to(p)),'sha256':digest.hexdigest()})
    records[name]={'version':d.version,'files':sorted(files,key=lambda x:x['path'])}
assert {'host-install','host-deploy','root-control','box-control','image-build'}<=set(records)
sites={pathlib.Path(sysconfig.get_path(k)).resolve(strict=True) for k in ('purelib','platlib')}
assert all(site.is_relative_to(p) for site in sites), sites
for site in sorted(sites):
    for f in site.rglob('*'):
        if f.is_file():
            assert f.resolve() in claimed, ('unrecorded site-package member',str(f))
assert all(pathlib.Path(x.__file__).resolve() in claimed for x in modules)
g=pathlib.Path(consumer.__file__).read_bytes()
j=pathlib.Path(journal.__file__).read_bytes()
assert hashlib.sha256(g).hexdigest()=='00bc5dbc9aa0da165e2923cec10f68f3639b850a7913a733561cf8e700972981'
assert hashlib.sha256(j).hexdigest()=='e29e930b9c57dbbeeb033a5eac83f464df6dd5d82a6246a9500f457092f3a894'
assert hashlib.sha1(b'blob '+str(len(j)).encode()+b'\0'+j).hexdigest()=='de63bac2261d639eb9f1177ef92651bbd3fcb750'
assert any(e.group=='console_scripts' and e.name=='host-deploy-gateway' and e.value=='zog.host_deploy.gateway.consumer:main' for e in m.distribution('host-deploy').entry_points)
print('GATEWAY_STAGE_RECORD_ALIASES '+json.dumps(aliases),file=sys.stderr,flush=True)
print(json.dumps(records,sort_keys=True))
"""
def main():
    assert os.geteuid() == 0 and sys.version_info[:2] == (3,12)
    assert "Amazon Linux" in Path("/etc/os-release").read_text()
    assert os.environ.get("ZOG_DISPOSABLE_GATEWAY_STAGE") == "yes"
    assert not Path("/run/systemd/system").exists()
    for p in ("/var/lib/zog-task-c", "/var/lib/host-deploy-gateway"):
        assert not Path(p).exists(), p
    work = Path("/work")
    out = work/"gateway-candidate-out"
    out.mkdir(exist_ok=False)
    token = os.environ["GITHUB_RUN_ID"]+"-"+os.environ["GITHUB_RUN_ATTEMPT"]
    assert re.fullmatch("[0-9]+-[0-9]+",token)
    release = Path("/opt/zog/task-c/gateway-versions")/("31-"+token)
    release.mkdir(parents=True,exist_ok=False)
    wheelhouse = out/"wheelhouse"
    wheelhouse.mkdir()
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        sources = []
        for name,pin in PINS.items():
            repo = work/"companions"/name
            assert subprocess.check_output(["git","-C",str(repo),"rev-parse","HEAD"],text=True).strip()==pin
            archive = tmp/(name+".tar")
            run("git","-C",repo,"archive","--format=tar","-o",archive,pin)
            dest = tmp/name
            dest.mkdir()
            run("tar","-xf",archive,"-C",dest)
            sources.append(dest/"box-control" if name=="box-control" else dest)
        shutil.copyfile(tmp/"host-deploy/tools/gateway_installed_journal_readback.py",release/"probe.py")
        (release/"probe.py").chmod(0o644)
        builder = tmp/"builder"
        run(sys.executable,"-I","-m","venv",builder)
        pip = builder/"bin/python"
        run(pip,"-I","-m","pip","--isolated","wheel","--no-cache-dir","--wheel-dir",wheelhouse,*sources)
        wheels = sorted(wheelhouse.glob("*.whl"))
        assert wheels and len(wheels)==len(list(wheelhouse.iterdir()))
        venv = release/"venv"
        run(sys.executable,"-I","-m","venv","--copies","--without-pip",venv)
        target = venv/"bin/python"
        run(pip,"-I","-m","pip","--isolated","--python",target,"install","--no-index","--no-compile",*wheels)
        run(pip,"-I","-m","pip","--isolated","--python",target,"check")
        verifier = run(target,"-I","-B","-c",VERIFY,capture_output=True,text=True)
        if verifier.stderr:
            print(verifier.stderr,file=sys.stderr,flush=True)
        records = json.loads(verifier.stdout)
        launcher = venv/"bin/host-deploy-gateway"
        assert launcher.read_bytes().splitlines()[0]==("#!"+str(target)).encode()
    inv = out/"runtime-inventory.json"
    inv.write_text(json.dumps(inventory(release),sort_keys=True,indent=2)+"\n")
    rec = out/"installed-records.json"
    rec.write_text(json.dumps(records,sort_keys=True,indent=2)+"\n")
    archive = out/"gateway-runtime.tar"
    run("tar","--numeric-owner","-cf",archive,"-C",release.parent,release.name)
    manifest = {"schema":"zog-gateway-journal-runtime-candidate-v1","sources":PINS,"release":str(release),
        "python":sys.version,"base_python_sha256":sha(Path(sys.executable).resolve()),
        "os_release":Path("/etc/os-release").read_text(),
        "os_packages":subprocess.check_output(["rpm","-qa"],text=True).splitlines(),
        "wheel_sha256":{p.name:sha(p) for p in wheels},
        "archive_sha256":sha(archive),"inventory_sha256":sha(inv),"installed_records_sha256":sha(rec),
        "probe_sha256":sha(release/"probe.py"),"unit_changed":False,"journal_opened":False,
        "worker_started":False,"native_approved":False}
    (out/"manifest.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
    print("ZOG_GATEWAY_RUNTIME_CANDIDATE",json.dumps({k:v for k,v in manifest.items() if k!="os_packages"}),flush=True)
if __name__=="__main__":
    main()
