"""Actual Amazon Linux split-site wheel installation, no manual relocation."""
import json, os, sys, subprocess, hashlib
from pathlib import Path
from zog.host_install import compiler_installation_evidence as e

prefix=Path(sys.prefix)
site=prefix/"lib/python3.12/site-packages"
plat=prefix/"lib64/python3.12/site-packages"
assert plat.is_dir() and not (prefix/"lib64").is_symlink()
assert e.platform_site(prefix,site)==plat
refs=[dict(path=str(p),sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in sorted(Path("/var/lib/zog-ci-wheelhouse").glob("*.whl"))]
measured=e.inventory([prefix])
rows=e.wheel_closure(prefix,site,refs,measured,plat)
assert len(rows)==26
pure_dists={p.name for p in site.glob("*.dist-info")}
platform_dists={p.name for p in plat.glob("*.dist-info")}
assert len(pure_dists)==23 and len(platform_dists)==3
assert len(pure_dists | platform_dists)==len(rows)==26
assert {name for name,record in rows.items() if record["installation_root"]==str(plat)}==platform_dists
assert (prefix/"bin/root-control").read_bytes().splitlines()[0]==b"#!"+os.fsencode(prefix/"bin/python")
for folder in (site,plat):
    bad=folder/"unexpected.py";bad.write_text("unexpected")
    try:
        e.wheel_closure(prefix,site,refs,e.inventory([prefix]),plat)
    except e.Hold:
        pass
    else:
        raise AssertionError("unexpected file accepted")
    finally:
        bad.unlink()
print("AMAZON_SPLIT_SITE_RECORD_PASS",len(rows),sum(r["members"] for r in rows.values()))

# Bind actual native executable and standard library, including absent
# configured platform stdlib. Do not create placeholder directories.
probe="import json,os,sys,sysconfig;print(json.dumps(dict(version=sys.version,soabi=sysconfig.get_config_var('SOABI'),base_prefix=sys.base_prefix,kernel_executable=os.readlink('/proc/self/exe'),stdlib=sysconfig.get_path('stdlib'),platstdlib=sysconfig.get_path('platstdlib'),sys_path=sys.path)))"
base=Path("/usr/bin/python3.12")
direct=json.loads(subprocess.check_output([base,"-I","-B","-c",probe],text=True))
obs=json.loads(subprocess.check_output([prefix/"bin/python","-I","-B","-c",probe],text=True))
roots=[prefix,*sorted({Path(direct[k]).resolve() for k in ("stdlib","platstdlib") if Path(direct[k]).is_dir()})]
assert not Path(direct["platstdlib"]).exists()
aliases={}; native={str(base)}
for root in roots[1:]:
    for file in root.rglob("*"):
        if file.is_symlink():
            assert not file.is_dir()
            target=file.resolve(strict=True)
            aliases[str(file)]=dict(link=os.readlink(file),target=str(target))
            if not any(target.is_relative_to(r) for r in roots):native.add(str(target))
initial=e.inventory(roots,sorted(native),aliases)
import re
queue=list(initial);seen=set()
while queue:
    name=queue.pop()
    if name in seen or name in aliases:continue
    seen.add(name)
    with open(name,"rb") as stream:
        if stream.read(4)!=b"\x7fELF":continue
    hdr=e.command(["/usr/bin/readelf","-lW",name])
    dyn=e.command(["/usr/bin/readelf","-dW",name])
    loader=re.findall(r"Requesting program interpreter: ([^\]]+)",hdr)
    deps=e.command(["/usr/bin/ldd",name]) if loader or "(NEEDED)" in dyn else ""
    assert "not found" not in deps
    for alias in loader+re.findall(r"(/[^\s]+)\s+\(0x",deps):
        target=str(Path(alias).resolve(strict=True))
        if target not in initial and target not in native:native.add(target);queue.append(target)
all_files=e.inventory(roots,sorted(native),aliases)
assert not e.base_identity(prefix,prefix/"bin/python",all_files,obs,roots)["platstdlib_present"]
assert e.wheel_closure(prefix,site,refs,all_files,plat)==rows
for flag in ("-h","--help"):
    subprocess.run([prefix/"bin/python","-I","-B","-m","zog.root_control.daemon",flag],check=True,timeout=15)
print("AMAZON_NATIVE_CLOSURE_PASS",len(all_files))
