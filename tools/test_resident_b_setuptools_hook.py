#!/usr/bin/env python3
"""CI-only selected setuptools original-source wheel + actual startup observation.

Only runner interpreter, install prefix and ABI path are adapted. The
selected corrected producer test/install policy runs unmodified. Never
use this output as a native receipt or as authority to run a native image.
"""
import ast
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

def sha(data):
    return hashlib.sha256(data).hexdigest()

def main():
    producer, scratch, published = map(lambda p:Path(p).resolve(),sys.argv[1:])
    assert sha(published.read_bytes())=="a59e362652f08dcd477c78bb6e7bd9d80a7995bc73ce773050228a348ce2e5bb"
    stage=producer/"project/package/resident312-setuptools/stages/final"
    source,=ast.literal_eval((stage/"sources.py").read_text())
    assert source["sha256"]=="7d872682c5d01cfde07da7bccc7b65469d3dca203318515ada1de5eda35efbf9"
    scratch.mkdir()
    upstream=scratch/"upstream"
    upstream.mkdir()
    with urllib.request.urlopen(source["url"],timeout=90) as response:
        raw=response.read(8*1024*1024+1)
    assert len(raw)<=8*1024*1024 and sha(raw)==source["sha256"]
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as a:
        assert sum(m.size for m in a.getmembers())<64*1024*1024
        assert all(m.isfile() or m.isdir() for m in a.getmembers())
        a.extractall(upstream,filter="data")
    recipe=ast.literal_eval((stage/"build.py").read_text())
    env={**os.environ,"PIP_NO_INDEX":"1","PYTHONNOUSERSITE":"1","PYTHONSAFEPATH":"1"}
    env.pop("PYTHONPATH",None);env.pop("PYTHONHOME",None);env.pop("SETUPTOOLS_USE_DISTUTILS",None)
    for phase in ("build","test"):
        command,=recipe[phase]
        adapted=command[-1].replace("/usr/bin/python3.12",sys.executable)
        subprocess.run([*command[:-1],adapted],cwd=scratch,env=env,check=True)
    wheel,=upstream.glob("*/dist/setuptools-82.0.1-py3-none-any.whl")
    with zipfile.ZipFile(wheel) as built,zipfile.ZipFile(published) as reference:
        for n in ("distutils-precedence.pth","_distutils_hack/__init__.py","_distutils_hack/override.py"):
            assert built.read(n)==reference.read(n),n
    command,=recipe["install"]
    original=command[-1].replace("/usr/bin/python3.12",sys.executable).replace("--destdir","--prefix=/usr --destdir")
    original=original.replace("/usr/lib/python3.12/","/usr/lib/python"+f"{sys.version_info.major}.{sys.version_info.minor}"+"/")
    assert "--no-compile-bytecode" in original
    dest=scratch/"selected-root"
    dest.mkdir()
    subprocess.run([*command[:-1],original],cwd=scratch,env={**env,"DESTDIR":str(dest)},check=True)
    site,=dest.glob("usr/lib/python*/site-packages")
    assert not list(dest.rglob("*.pyc"))
    assert all(not p.is_symlink() for p in site.rglob("*"))
    assert set(p.relative_to(site).as_posix() for p in site.rglob("*") if p.is_file())==set(zipfile.ZipFile(wheel).namelist())
    # Independent actual startup in an empty venv, using exact copied
    # installer output. No site.addsitedir() simulation or PYTHONPATH.
    venv=scratch/"probe"
    subprocess.run([sys.executable,"-m","venv","--without-pip",str(venv)],check=True)
    probe_site,=venv.glob("lib/python*/site-packages")
    assert not list(probe_site.iterdir())
    shutil.copytree(site,probe_site,dirs_exist_ok=True)
    program=r"""
import json, os, sys
from pathlib import Path
site=Path(sys.argv[1])
prefix="usr/lib/python3.12/site-packages/"
def normalized(path):
    return prefix+Path(path).relative_to(site).as_posix()
present="_distutils_hack" in sys.modules
finders=[[getattr(f,"__module__",type(f).__module__),getattr(f,"__name__",type(f).__name__)] for f in sys.meta_path]
paths=list(sys.path)
assert present and str(site) in paths and not any("site-packages" in p and p!=str(site) for p in paths)
shim=normalized(sys.modules["_distutils_hack"].__file__)
import distutils
result={"policy":"setuptools-82.0.1-distutils-local-v1","isolated":bool(sys.flags.isolated),
        "site_enabled":not bool(sys.flags.no_site),"dont_write_bytecode":sys.dont_write_bytecode,
        "setuptools_use_distutils":os.environ.get("SETUPTOOLS_USE_DISTUTILS"),"meta_path":finders,
        "shim_origin":shim,"distutils_origin":normalized(distutils.__file__),
        "shim_loaded_at_startup":present}
print(json.dumps(result,sort_keys=True))
"""
    observation=subprocess.run([str(venv/"bin/python"),"-I","-B","-c",program,str(probe_site)],
                               env=env,cwd=scratch,check=True,capture_output=True,text=True)
    result=json.loads(observation.stdout)
    shutil.copy2(wheel,scratch/wheel.name)
    (scratch/"startup.json").write_text(json.dumps(result,sort_keys=True))
    (scratch/"site-path.txt").write_text(str(site))
    # Compute the actual selected stage fingerprint via the producer's
    # recipe materializer and metadata reader, not a made-up recipe digest.
    materialized=scratch/"materialized"
    materialized.mkdir()
    program=r"""
import sys
from pathlib import Path
from zog.image_build.recipe_snapshots import _materialize_one
from zog.image_build.metadata import load_package
catalogue,destination=map(Path,sys.argv[1:])
entry={"id":"resident312-setuptools-final","project":"resident312-setuptools",
       "recipe":"resident312-setuptools/stages/final"}
_materialize_one(catalogue,destination,entry)
package=load_package(destination/entry["id"])
print(package.fingerprint)
"""
    recipe_env={**env,"PYTHONPATH":str(producer/"src")}
    fingerprint=subprocess.check_output([sys.executable,"-B","-c",program,
                  str(producer/"project/package"),str(materialized)],env=recipe_env,text=True).strip()
    assert len(fingerprint)==64 and all(c in "0123456789abcdef" for c in fingerprint)
    (scratch/"recipe-fingerprint.txt").write_text(fingerprint)
    print("SETUPTOOLS_SELECTED_RECIPE_FINGERPRINT",fingerprint)
    print("SOURCE_BUILT_SETUPTOOLS_RUNNER_ONLY",sha(wheel.read_bytes()),len(zipfile.ZipFile(wheel).namelist()),result)
if __name__=="__main__":
    main()
