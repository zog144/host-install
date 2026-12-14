"""Actual aggregate wheel installation/RECORD readback on disposable CI VM.
No hosted capability override. No service activation, grant or native claim.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from zog.host_install import compiler_installation_evidence as e


def main():
    assert os.geteuid()==0
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    bundle=Path(sys.argv[1]).resolve()
    root=Path(tempfile.mkdtemp(prefix="zog-adoption-aggregate-",dir="/root"))
    try:
        # Runner installs only the exact newly built wheelhouse; no component
        # development wheels or source overlays on runtime sys.path.
        wheelhouse=root/"wheels";wheelhouse.mkdir()
        for p in (bundle/"wheels").glob("*.whl"):shutil.copyfile(p,wheelhouse/p.name)
        prefix=root/"venv"
        subprocess.run(["/usr/bin/python3.12","-I","-B","-m","venv","--copies","--without-pip",prefix],check=True)
        link=prefix/"lib64"
        if link.is_symlink():
            assert os.readlink(link)=="lib";link.unlink()
        # pip from CI build interpreter only, not part of native evidence.
        subprocess.run([sys.executable,"-I","-B","-m","pip","--python",prefix/"bin/python",
                        "--isolated","install","--no-index","--no-compile",*sorted(wheelhouse.glob("*.whl"))],check=True)
        site=prefix/"lib/python3.12/site-packages"
        refs=[dict(path=str(p),sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in sorted(wheelhouse.glob("*.whl"))]
        measured=e.inventory([prefix])
        result=e.wheel_closure(prefix,site,refs,measured)
        receipt=json.loads((bundle/"aggregate-source-receipt.json").read_bytes())
        assert next(v["wheel"]["sha256"] for k,v in result.items() if k.startswith("zog-"))==receipt["aggregate_wheel"]
        assert subprocess.check_output([prefix/"bin/python","-I","-B","-m","pip","--isolated","check"],text=True).strip()=="No broken requirements found."
        script=r"""
import importlib.metadata as md, json,sys
from pathlib import Path
from zog.image_build import portable_authority
from zog.host_install import compiler_installation_evidence
from zog.box_control.shared_builds import CLIENT_COMPLETE
from zog.root_control.shared_compilation import LIVE_ACTIVATION
from zog.root_control.shared_execution import CAPABILITY_COMPLETE
d=md.distribution('zog')
assert not CLIENT_COMPLETE and not LIVE_ACTIVATION and not CAPABILITY_COMPLETE
eps={e.name:e.value for e in d.entry_points if e.group=='console_scripts'}
assert eps['host-install-compiler-installation-inspect']=='zog.host_install.compiler_installation_evidence:main'
assert eps['root-control']=='zog.root_control.daemon:main'
assert eps['image-build']=='zog.image_build.__main__:main'
assert all(Path(m.__file__).is_relative_to(Path(sys.prefix)) for m in (portable_authority,compiler_installation_evidence))
print(json.dumps(dict(distribution=d.version,capability='off',installed=True,source_override=False)))
"""
        print(subprocess.check_output([prefix/"bin/python","-I","-B","-c",script],text=True).strip())
        print("AGGREGATE_INSTALLED_RECORD_PASS",len(result),sum(r["members"] for r in result.values()),len(measured))
        # Change an installed module and attempt to bless it with a forged
        # RECORD: original archive comparison must still reject.
        module=site/"zog/image_build/portable_authority.py"
        record=next(site.glob("zog-*.dist-info/RECORD"))
        old=module.read_bytes();original_record=record.read_text()
        module.write_bytes(old+b"\n# substituted\n")
        import csv,io
        rows=list(csv.reader(io.StringIO(original_record)))
        for row in rows:
            if row[0]=="zog/image_build/portable_authority.py":
                row[1]=e.record_hash(module.read_bytes());row[2]=str(module.stat().st_size)
        buf=io.StringIO();csv.writer(buf).writerows(rows);record.write_text(buf.getvalue())
        try:e.wheel_closure(prefix,site,refs,e.inventory([prefix]))
        except e.Hold as exc:assert "installed wheel member differs" in str(exc)
        else:raise AssertionError("forged installed RECORD accepted")
        print("AGGREGATE_TAMPER_REFUSED")
    finally:shutil.rmtree(root)


if __name__=="__main__":main()
