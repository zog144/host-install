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
    assert "ExecStart=/usr/bin/host-discover --managed-approved-beacon\n" in beacon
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
    for name in ("host-install","host-discover","host-discover-supervisor"):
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
