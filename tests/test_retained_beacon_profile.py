"""Offline installed unit graph for a committed retained migration."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
from zog.host_install import beacon_profile as profile
from zog.host_install.state_contract import StateError

@pytest.mark.parametrize("backend",["root-directory","volume"])
def test_retained_profile_graph(tmp_path,backend):
    consumer=Path(os.environ["RETAINED_DISCOVER_SOURCE"])
    producer=Path(os.environ["RETAINED_INSTALL_SOURCE"])
    out=tmp_path/"overlay"
    result=profile.stage(consumer,producer,out,retained_backend=backend)
    assert profile.stage(consumer,producer,out,retained_backend=backend)==result
    assert result["consumer_commit"]==profile.RETAINED_CONSUMER_COMMIT
    assert result["reviewed_runtime_modules"]==20 and not result["services_enabled"]
    manifest=json.loads((out/"profile.json").read_text())
    assert manifest["retained_storage_backend"]==backend
    units=out/"etc/systemd/system"
    assert set(manifest["files"])=={
        "host-install-admission.socket","host-install-admission.service",
        "host-discover-supervisor.socket","host-discover-supervisor.service",
        "host-discover-beacon.service"}
    for name,digest in manifest["files"].items():
        data=(units/name).read_bytes()
        assert hashlib.sha256(data).hexdigest()==digest
        assert b"state-initialize" not in data and b"state-prepare" not in data
        assert b"host-install-identity.service" not in data
        assert b"beacon-prepare" not in data and b"retained-migration" not in data
        assert (b"state.mount" in data)==(backend=="volume")
    beacon=(units/"host-discover-beacon.service").read_text()
    assert "ExecStart=/usr/bin/python3 -I -B /usr/bin/host-discover --managed-approved-beacon\n" in beacon
    assert "Requires=host-install-admission.service host-discover-supervisor.service" in beacon
    for prefix in ("host-install-admission","host-discover-supervisor"):
        socket=(units/(prefix+".socket")).read_text()
        service=(units/(prefix+".service")).read_text()
        assert "Accept=no" in socket and "SocketGroup=host-discover" in socket
        assert "SocketMode=0660" in socket and "Sockets="+prefix+".socket" in service
        assert "User=root" in service
    assert set(manifest["disabled_profiles"]) >= {"host-install-identity.service","host-install-prepare.service"}
    assert not (out/"state").exists()
    with pytest.raises(StateError):
        profile.stage(consumer,producer,out,retained_backend="volume" if backend=="root-directory" else "root-directory")
    if backend=="volume":
        (units/"state.mount").write_text((producer/"examples/systemd/state.mount.in").read_text().replace("@STATE_PARTUUID@","11111111-1111-4111-8111-111111111111"))
    targets={"sysinit.target":"","sockets.target":"Before=basic.target\n",
        "basic.target":"Requires=sysinit.target sockets.target\nAfter=sysinit.target sockets.target\n",
        "multi-user.target":"Requires=basic.target\nAfter=basic.target\nWants=host-discover-beacon.service\n",
        "shutdown.target":"","local-fs.target":"","local-fs-pre.target":"","network-online.target":""}
    for name,body in targets.items():(units/name).write_text("[Unit]\nDefaultDependencies=no\n"+body)
    for name in ("host-install","host-discover","host-discover-supervisor","python3"):
        exe=out/"usr/bin"/name;exe.parent.mkdir(parents=True,exist_ok=True)
        exe.write_text("#!/bin/sh\nexit 0\n");exe.chmod(0o755)
    (out/"etc/passwd").write_text("root:x:0:0::/root:/bin/sh\nhost-discover:x:970:970::/state/host-discover:/usr/sbin/nologin\n")
    (out/"etc/group").write_text("root:x:0:\nhost-discover:x:970:\narchive-consumers:x:972:\nhost-control:x:973:\n")
    p=subprocess.run(["systemd-analyze","verify","--generators=no","--man=no",
                      "--root="+str(out),"multi-user.target"],capture_output=True,text=True)
    assert p.returncode==0 and "ordering cycle" not in p.stderr.lower(),p.stderr

def test_retained_installed_candidate_attestation():
    result=profile.verify_installed(python_executable=sys.executable,retained=True)
    assert result["consumer_commit"]==profile.RETAINED_CONSUMER_COMMIT
    assert set(result["modules"])==set(profile.RETAINED_MODULE_BLOBS)
    assert not result["station_approval_authorized"]
    assert not result["effective_launch_verified"]
    assert result["additional_retained_launch_attestation_required"]


def test_retained_launch_rejects_mismatched_launcher(tmp_path, monkeypatch):
    from zog.host_install import retained_launch_attestation as launch
    script=tmp_path/"host-discover"
    python=Path("/usr/bin/python3")
    module="zog.host_discover.daemon"
    good=(
        "#!/usr/bin/python3\n"
        "# -*- coding: utf-8 -*-\n"
        "import re\nimport sys\nfrom zog.host_discover.daemon import main\n"
        "if __name__ == '__main__':\n"
        "    sys.argv[0] = re.sub(r'(-script\\.pyw|\\.exe)?$', '', sys.argv[0])\n"
        "    sys.exit(main())\n"
    ).encode()
    # Temporary path only: protected ancestry is covered by existing tests;
    # this exercises the actual byte/command gate even if the new bytes are
    # self-consistent with the supplied digest.
    monkeypatch.setattr(launch,"protected_file",lambda path: Path(path).read_bytes())
    script.write_bytes(good);script.chmod(0o755)
    assert launch.verify_launcher(script,python,module,hashlib.sha256(good).hexdigest())
    for bad in (good.replace(b"/usr/bin/python3",b"/opt/other/bin/python3"),
                good.replace(b"zog.host_discover.daemon",b"zog.host_discover.supervisor")):
        script.write_bytes(bad)
        with pytest.raises(StateError):
            launch.verify_launcher(script,python,module,hashlib.sha256(bad).hexdigest())


def test_retained_effective_command_and_environment(tmp_path, monkeypatch):
    from zog.host_install import retained_launch_attestation as launch
    name="host-discover-beacon.service"
    fragment=tmp_path/name
    fragment.write_text("approved unit")
    monkeypatch.setattr(launch,"protected_file",lambda path: Path(path).read_bytes())
    argv=["/usr/bin/python3","-I","-B","/usr/bin/host-discover","--managed-approved-beacon"]
    props={"LoadState":"loaded","NeedDaemonReload":"no","DropInPaths":"",
           "FragmentPath":str(fragment),"User":"host-discover","Group":"host-discover",
           "Environment":"","EnvironmentFiles":"","PassEnvironment":"",
           "WorkingDirectory":"/",
           "ExecStart":"{ path="+argv[0]+" ; argv[]="+" ".join(argv)+" ; ignore_errors=no ; }"}
    sha=hashlib.sha256(fragment.read_bytes()).hexdigest()
    launch.verify_effective(name,props,argv,sha,"host-discover")
    for change in ({"ExecStart":props["ExecStart"].replace("/usr/bin/host-discover","/opt/other/host-discover")},
                   {"DropInPaths":"/etc/systemd/system/override.conf"},
                   {"Environment":"PYTHONPATH=/foreign"},
                   {"NeedDaemonReload":"yes"},
                   {"RootDirectory":"/foreign"}):
        with pytest.raises(StateError):
            launch.verify_effective(name,{**props,**change},argv,sha,"host-discover")


@pytest.mark.parametrize("launcher,module", [
    ("host-install","zog.host_install.cli"),
    ("host-discover","zog.host_discover.daemon"),
    ("host-discover-supervisor","zog.host_discover.supervisor"),
])
def test_retained_launch_exact_pip_26_wrapper(tmp_path, monkeypatch, launcher, module):
    from zog.host_install import retained_launch_attestation as launch
    script=tmp_path/launcher
    python=Path("/root/zog-retained-launch/bin/python3")
    good=(
        "#!"+str(python)+"\n"
        "import sys\nfrom "+module+" import main\n"
        "if __name__ == '__main__':\n"
        "    sys.argv[0] = sys.argv[0].removesuffix('.exe')\n"
        "    sys.exit(main())\n"
    ).encode()
    monkeypatch.setattr(launch,"protected_file",lambda path: Path(path).read_bytes())
    script.write_bytes(good);script.chmod(0o755)
    assert launch.verify_launcher(script,python,module,hashlib.sha256(good).hexdigest())
    for bad in (good.replace(str(python).encode(),b"/usr/bin/python3"),
                good.replace(module.encode(),b"zog.foreign.cli"),
                good.replace(b"removesuffix('.exe')",b"removesuffix('.py')"),
                good.replace(b"    sys.exit(main())",b"    main()"),
                good+b"# extra code\n"):
        script.write_bytes(bad)
        with pytest.raises(StateError):
            launch.verify_launcher(script,python,module,hashlib.sha256(bad).hexdigest())
    script.write_bytes(good)
    with pytest.raises(StateError):
        launch.verify_launcher(script,python,module,"0"*64)
