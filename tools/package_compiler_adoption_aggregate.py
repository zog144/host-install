#!/usr/bin/env python3
"""Build an internal aggregate candidate, never publish or select capability.

Exact clean Git source trees only. The baseline zog aggregate's unrelated
packages/manifest are preserved; overlay the explicitly reviewed compiler
tuple, Host-install collector, Host-deploy verifier and Host-identify reader.
The output receipt is build provenance, not installed/native approval.
"""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tomllib

BASE="d47d86b363824c718d9c165124cb55bbed12e0f9"
PINS={
 "image-build":"5668970053b71702a9d0aecd91e5ddcacd175dfb",
 "box-control":"007bc2ff8b87ee2270b74a1adb7b7ca46e83132c",
 "root-control":"3ba448591cda10a323c7843e46d15eaeaadde8c6",
 "build-record":"c2e7af62c78b0d7f8a9be66f697b169df5da0b72",
 "host-deploy":"b6091904622756028aaf97e6b784ad279422fb50",
 "host-identify":"59dbc181f54c6ac29ee5eb1f83b6f322fb73c037",
}
VERSION="0.1.0+compiler.native.split.site"
ENTRY='host-install-compiler-installation-inspect = "zog.host_install.compiler_installation_evidence:main"\nhost-deploy-compiler-adoption-authority = "zog.host_deploy.compiler_adoption_authority:main"'


def need(ok,msg):
    if not ok:raise ValueError(msg)


def run(*args):
    return subprocess.check_output([str(a) for a in args],text=True).strip()


def git(repo,*args):
    return run("git","-C",repo,*args)


def selection(repo,expected):
    need(git(repo,"rev-parse","HEAD")==expected and not git(repo,"status","--porcelain","--untracked-files=no"),
         "selected checkout differs")
    return dict(revision=expected,tree=git(repo,"rev-parse","HEAD^{tree}"))


def extract(repo,revision,dest,relative=None):
    # Only regular repository files and directories from an explicitly
    # selected source checkout; do not archive local build products.
    args=["git","-C",str(repo),"archive","--format=tar",revision]
    if relative:args.append(relative)
    with subprocess.Popen(args,stdout=subprocess.PIPE) as p:
        with tarfile.open(fileobj=p.stdout,mode="r|") as tar:
            for member in tar:
                target=dest/member.name
                need(not Path(member.name).is_absolute() and ".." not in Path(member.name).parts
                     and (member.isfile() or member.isdir()),"unsupported Git archive member")
                if member.isdir():target.mkdir(parents=True,exist_ok=True);continue
                target.parent.mkdir(parents=True,exist_ok=True)
                with target.open("xb") as out:
                    shutil.copyfileobj(tar.extractfile(member),out)
        need(p.wait()==0,"Git archive failed")


def component_version(root,module):
    project=tomllib.loads((root/"pyproject.toml").read_text())["project"]
    if "version" in project:return project["version"]
    for node in ast.parse((root/"src/zog"/module/"__init__.py").read_text()).body:
        if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=="__version__" for t in node.targets):
            return ast.literal_eval(node.value)
    raise ValueError("component version unavailable")


def assemble(base,companions,host_install,revision,output):
    output.mkdir()
    baseline=selection(base,BASE)
    # Only build from explicit source, not a mutable installed environment.
    source=output/"aggregate";source.mkdir()
    extract(base,BASE,source)
    manifest_path=source/"src/zog/_release_manifest.json"
    manifest=json.loads(manifest_path.read_text())
    need(manifest["distribution"]=="zog" and manifest["version"]=="0.1.0","unexpected aggregate baseline")
    components={c["program"]:c for c in manifest["components"]}
    overlays={}
    for name,commit in {**PINS,"host-install":revision}.items():
        repo=host_install if name=="host-install" else companions/name
        overlays[name]=selection(repo,commit)
        local="box-control" if name=="box-control" else ""
        root=repo/local
        module=name.replace("-","_")
        component=root/"src/zog"/module
        need(component.is_dir(),"selected component missing")
        relative=Path(local)/"src/zog"/module
        scratch=output/("source-"+name);scratch.mkdir()
        extract(repo,commit,scratch,relative.as_posix())
        target=source/"src/zog"/module
        shutil.rmtree(target)
        shutil.move(str(scratch/relative),target)
        components[name]["revision"]=commit
        components[name]["component_version"]=component_version(root,module)
    manifest["version"]=VERSION
    manifest_path.write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
    init=source/"src/zog/__init__.py"
    need(init.read_text().count("__version__ = '0.1.0'")==1,"aggregate version differs")
    init.write_text(init.read_text().replace("__version__ = '0.1.0'", "__version__ = '"+VERSION+"'"))
    meta=source/"pyproject.toml"
    text=meta.read_text()
    for old,new in (
       ('version = "0.1.0"','version = "'+VERSION+'"'),
       ('"cryptography>=44"','"cryptography>=44,<49"'),
       ('[project.scripts]','[project.scripts]\n'+ENTRY),
       ('"zog.host_install" = ["systemd/*"]','"zog.host_install" = ["systemd/*", "systemd/task-c-local/*"]'),
       ('"zog.host_deploy" = ["beacon_sources.json", "beacon_installation/*"]',
        '"zog.host_deploy" = ["beacon_sources.json", "beacon_installation/*", "*.service", "*.timer"]\n"zog.host_deploy.gateway" = ["*.service"]')):
        need(text.count(old)==1,"aggregate metadata baseline changed")
        text=text.replace(old,new)
    meta.write_text(text)
    # Verify the original source gate is NOT rewritten.
    need("CLIENT_COMPLETE = True" in (source/"src/zog/box_control/shared_builds.py").read_text()
         and "LIVE_ACTIVATION = False" in (source/"src/zog/root_control/shared_compilation.py").read_text(),
         "unexpected installed capability source")
    wheelhouse=output/"wheels";wheelhouse.mkdir()
    # Preserve all 25 runtime dependency versions from the accepted PR96
    # wheelhouse (outer SHA-256 3e33738e6364d34a22edb7034a746c6101031d878086de31814b7a9642ebd237).
    # Packaging-only constraint: no installed metadata or verification changes.
    constraints=output/"pr96-dependency-constraints.txt"
    constraints.write_text("""asgiref==3.14.0
boto3==1.45.8
botocore==1.45.8
certifi==2026.11.20
cffi==2.1.1
charset-normalizer==3.5.3
cryptography==48.0.1
dbus-next==0.2.3
django==5.2.20
dnspython==2.9.2
http-message-signatures==2.2.0
http-sf==1.5.0
idna==3.22
jmespath==1.1.0
pip==26.3.1
pycparser==3.12
pyjwt==2.15.1
python-dateutil==4.0.0
requests==2.34.2
s3transfer==0.19.5
sqlparse==0.6.1
typing-extensions==4.16.0
tzdata==2026.6
urllib3==2.8.1
waitress==3.0.2
""")
    subprocess.run([sys.executable,"-m","pip","wheel","--no-build-isolation","--wheel-dir",str(wheelhouse),
                    "--constraint",str(constraints),str(source),"pip"],check=True)
    wheels=list(wheelhouse.glob("zog-*.whl"))
    need(len(wheels)==1,"ambiguous aggregate wheel")
    receipt=dict(schema=1,kind="zog-compiler-aggregate-source-v1",aggregate_base=baseline,
                 overlays=overlays,sources={k:v["revision"] for k,v in components.items()},
                 aggregate_wheel=hashlib.sha256(wheels[0].read_bytes()).hexdigest())
    helper=output/"journal-wait"
    source_file=source/"src/zog/root_control/native/journal-wait.c"
    subprocess.run(["gcc","-static","-O2","-Wall","-Wextra","-Werror","-o",str(helper),str(source_file)],check=True)
    (output/"journal-build-receipt.json").write_text(json.dumps(dict(schema=1,source_sha256=hashlib.sha256(source_file.read_bytes()).hexdigest(),executable_sha256=hashlib.sha256(helper.read_bytes()).hexdigest(),root_control_revision=PINS["root-control"]),sort_keys=True)+"\n")
    (output/"aggregate-source-receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
    print("AGGREGATE_SOURCE_CANDIDATE",wheels[0].name,receipt["aggregate_wheel"],len(list(wheelhouse.glob("*.whl"))))
    print("AGGREGATE_COMPLETE_SOURCE_RECEIPT",json.dumps(receipt,sort_keys=True,separators=(",",":")))
    print("AGGREGATE_JOURNAL_RECEIPT",(output/"journal-build-receipt.json").read_text().strip())


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("base","companions","host_install","output"):p.add_argument("--"+name.replace("_","-"),type=Path,required=True)
    p.add_argument("--revision",required=True)
    a=p.parse_args()
    assemble(a.base.resolve(),a.companions.resolve(),a.host_install.resolve(),a.revision,a.output.resolve())
