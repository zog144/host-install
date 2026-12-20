"""Actual Amazon Linux split-site wheel installation, no manual relocation."""
import json, os, sys, subprocess, hashlib
from pathlib import Path
from zog.host_install import compiler_installation_evidence as e

prefix=Path(sys.prefix)
site=prefix/"lib/python3.12/site-packages"
plat=prefix/"lib64/python3.12/site-packages"
assert plat.is_dir() and not (prefix/"lib64").is_symlink()
assert e.platform_site(prefix,site)==plat
refs=[dict(path=str(p),sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in sorted(Path("/bundle/wheels").glob("*.whl"))]
measured=e.inventory([prefix])
rows=e.wheel_closure(prefix,site,refs,measured,plat)
assert len(rows)==26
assert list(site.glob("*.dist-info")) and list(plat.glob("*.dist-info"))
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
