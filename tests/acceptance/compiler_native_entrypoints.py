"""Installed accepted PR86 runtime publication: real dropped-credential entrypoints.

No identity worker action, controller RPC, application STATE or compiler build.
The 37 readable modules are the actual additional files found by native Work.
"""
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

PREFIX = Path(sys.prefix)
PYTHON = PREFIX / "bin/python"
SITE = PREFIX / "lib/python3.12/site-packages"
PACKAGE = SITE / "zog/image_build"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
PRODUCER_FILES = """
__main__.py
application_data_targets.py
archive_mirror.py
artifact_observations.py
artifact_roles.py
box_control_adapter.py
compiler_baseline.py
compiler_extension.py
configuration.py
dependency_composition.py
developer/__init__.py
developer/catalogue.py
developer/host.py
developer/seed.py
developer/seed_build.py
filesystem_transfer.py
first_fonts.py
generation_provenance.py
host_export.py
licensing.py
pins.py
portable_adoption.py
portable_authority.py
portable_cli.py
portable_generation.py
portable_import.py
portable_retention.py
portable_root.py
provenance.py
recipe_snapshots.py
rootfs_compatibility.py
runtime_facilities.py
shared_compilation.py
source_provenance.py
stages.py
test_fixtures.py
trace_records.py
""".strip().splitlines()

assert os.geteuid() == 0, "the test must control exact child credentials"
assert len(PRODUCER_FILES) == 37
assert PYTHON.is_file() and PACKAGE.is_dir()
assert PREFIX == Path("/var/lib/zog/compiler-installation/prefixes/pr86-17376465832/runtime")
assert all((PACKAGE / relative).is_file() for relative in PRODUCER_FILES)

# The system interpreter and accepted installed wheels stay root-owned. Only
# software access, not writable operational state, is tested or permitted.
for path in (PREFIX, PREFIX / "bin", SITE, PACKAGE, PACKAGE / "developer"):
    s = path.lstat()
    assert stat.S_ISDIR(s.st_mode) and (s.st_uid, s.st_gid) == (0, 0), str(path)
    assert not stat.S_IMODE(s.st_mode) & 0o022, str(path)
for p in (PREFIX / "pyvenv.cfg", PYTHON, *(PACKAGE / f for f in PRODUCER_FILES)):
    s = p.lstat()
    assert stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_gid == 0, str(p)
    assert not stat.S_IMODE(s.st_mode) & 0o022, str(p)

def run(uid, gid, groups, args, *, prefix=PREFIX):
    cmd = [str(PYTHON), "-I", "-B", *args]
    r = subprocess.run(cmd, user=uid, group=gid, extra_groups=groups,
                       cwd="/", env=ENV, stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=30, text=True)
    assert r.returncode == 0, dict(cmd=cmd, uid=uid, gid=gid,
                                   code=r.returncode, stderr=r.stderr)
    return r.stdout

# Exactly the credential tuple used by state_initialize.worker_process.
identity_probe = r'''
import os,sys,importlib,json
assert os.getresuid()==(970,970,970) and os.getresgid()==(970,970,970)
assert sorted(os.getgroups())==[972,973]
paths={}
for n in ("zog.host_install.identity_worker","zog.host_identify.initialization",
          "cryptography.hazmat.bindings._rust"):
    mod=importlib.import_module(n)
    paths[n]=getattr(mod,"__file__",None)
assert all(paths.values())
print(json.dumps(paths,sort_keys=True))
'''
identity = json.loads(run(970, 970, [972, 973], ["-c", identity_probe]))
assert all(Path(p).is_relative_to(PREFIX) for p in identity.values()), identity
print("PR86_IDENTITY_WORKER_IMPORT_PASS", len(identity))

# Actual PR73 child: same UID:GID as selected Project owner, NO extra groups;
# not root, not an installed-package top-level import mock.
producer_probe = r'''
import os,sys,json,importlib
from pathlib import Path
assert os.getresuid()==(24201,24201,24201) and os.getresgid()==(24201,24201,24201)
assert os.getgroups()==[]
prefix=Path(sys.argv[1])
modules=("zog.image_build.__main__", "zog.image_build.portable_adoption",
         "zog.image_build.portable_cli","zog.image_build.first_fonts",
         "zog.image_build.compiler_baseline","zog.image_build.shared_compilation",
         "zog.image_build.configuration", "zog.image_build.box_control_adapter")
result={}
for name in modules:
    m=importlib.import_module(name)
    actual=Path(m.__file__)
    assert actual.is_relative_to(prefix/"lib/python3.12/site-packages"),actual
    result[name]=str(actual)
base=prefix/"lib/python3.12/site-packages/zog/image_build"
files="""__FILES__""".strip().splitlines()
for relative in files:
    with (base/relative).open("rb") as f: assert f.read(1)
print(json.dumps(dict(modules=result,files_read=len(files)),sort_keys=True))
'''.replace("__FILES__", "\n".join(PRODUCER_FILES))
producer = json.loads(run(24201, 24201, [], ["-c", producer_probe, str(PREFIX)]))
assert len(producer["modules"]) == 8 and producer["files_read"] == 37
print("PR86_PRODUCER_ENTRYPOINT_IMPORT_PASS", producer["files_read"])

# These invoke the exact -m package boundary and argparse parsers, not a fake
# Python import. Help must exit before reading Project, STATE or controller.
for op in ("plan-shared", "build"):
    help_text = run(24201, 24201, [], ["-m", "zog.image_build",
                    "--package-dir", "/absent-project/package",
                    "--state-dir", "/absent-project/state",
                    "--controller-config", "/absent-controller.json",
                    "--provenance-config", "/absent-provenance.json",
                    "--protected-adoption-selection", "/absent-current.json",
                    "--integrity-policy", "development",
                    "--compilation-environment", "shared",
                    "--extend-compiler", op, "--help"])
    assert "--" in help_text and "usage:" in help_text
print("PR86_ACTUAL_PRODUCER_CLI_PARSE_PASS", 2)
