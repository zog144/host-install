"""Run PR61's unmodified search-only fixture with the actual aggregate interpreter.

Hosted CI only. Reuse the upstream fixture's root preparation, UID24201 drop,
producer operations, assertions and refusal cases. Its component-wheel staging
and child launch are the only adapted pieces: no copied producer package and
no source package on sys.path. Test-only helper imports are explicit.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
from unittest.mock import patch

from zog.host_install import compiler_installation_evidence as evidence
from zog.image_build import portable_authority


def main():
    assert os.geteuid()==0
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    assert sys.flags.isolated and sys.dont_write_bytecode
    site=Path(sysconfig.get_path("purelib")).resolve()
    assert Path(portable_authority.__file__).resolve().is_relative_to(site)
    tests,pytest_site=map(Path,sys.argv[1:])
    sys.path.extend([str(pytest_site),str(tests)])
    import pytest
    os.environ.update(ZOG_SEARCH_ONLY_AUTHORITY="1",ZOG_PORTABLE_WHEEL_TARGET=str(site),
                      PYTHONPATH=str(pytest_site),PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
    copied=shutil.copytree
    launch=subprocess.run
    invoked=[]
    # Source fixture ordinarily stages a component wheel. Instead leave an
    # empty staging placeholder and use the existing exact aggregate site.
    def copy(src,dst,*args,**kwargs):
        if Path(src).resolve()==site and Path(dst).name=="wheel":
            Path(dst).mkdir()
            return dst
        return copied(src,dst,*args,**kwargs)

    worker=r"""
import os,runpy,sys,subprocess
from pathlib import Path
from zog.image_build import portable_authority
site=Path(os.environ["ZOG_PORTABLE_WHEEL_TARGET"]).resolve()
assert Path(portable_authority.__file__).resolve().is_relative_to(site)
assert sys.flags.isolated and sys.dont_write_bytecode
assert sys.path[0]!="" and not os.environ.get("PYTHONPATH")
sys.path.extend(sys.argv[1].split(os.pathsep))
sys.argv=sys.argv[2:]
original=subprocess.run
def cli(args,*a,**kw):
    if list(args[:4])==[sys.executable,"-B","-m","zog.image_build"]:
        args=[args[0],"-I",*args[1:]]
    return original(args,*a,**kw)
subprocess.run=cli
runpy.run_path(sys.argv[0],run_name="__main__")
"""
    def run(argv,*args,**kwargs):
        if isinstance(argv,list) and argv[:3]==["sudo","-n","env"] and "setpriv" in argv:
            idx=argv.index("setpriv")
            assert argv[idx+1:idx+5]==["--reuid=24201","--regid=24201","--clear-groups","--no-new-privs"]
            cut=idx+5
            assert argv[cut:cut+2]==[sys.executable,"-B"]
            script,operation,prefix=argv[cut+2:cut+5]
            assert Path(script).name=="test_search_only_authority.py"
            paths=next(x.split("=",1)[1] for x in argv[:idx] if x.startswith("PYTHONPATH=")).split(os.pathsep)
            assert Path(paths[0]).name=="wheel" and not list(Path(paths[0]).iterdir())
            assert Path(paths[1]).name=="tests"
            assert not any((Path(p)/"zog").exists() for p in paths[1:])
            if operation in ("adopt","reapprove","build"):
                assert Path(prefix).stat().st_mode & 0o7777==0o701
                evidence.access(Path(prefix),(24201,24201),1)
                invoked.append(operation)
            head=["PYTHONPATH=" if x.startswith("PYTHONPATH=") else
                  "ZOG_PORTABLE_WHEEL_TARGET="+str(site) if x.startswith("ZOG_PORTABLE_WHEEL_TARGET=") else x
                  for x in argv[:cut]]
            argv=[*head,sys.executable,"-I","-B","-c",worker,os.pathsep.join(paths[1:]),*argv[cut+2:]]
        return launch(argv,*args,**kwargs)

    with patch.object(shutil,"copytree",copy),patch.object(subprocess,"run",run):
        status=pytest.main(["-c","/dev/null","-p","no:cacheprovider","-q","-s",
                            str(tests/"test_search_only_authority.py")])
    assert status==0,status
    assert invoked==["adopt","reapprove","build"],invoked
    assert Path(portable_authority.__file__).resolve().is_relative_to(site)
    print("AGGREGATE_INSTALLED_ACL_FREE_SEARCH_ONLY_REAPPROVAL_BUILD_PASS",flush=True)


if __name__=="__main__":
    main()
