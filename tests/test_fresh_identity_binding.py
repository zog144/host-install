"""Root-owned post-consumption Host binding does not regenerate keys or grant control."""
import copy
import hashlib
import os
from pathlib import Path
import tempfile
import pytest
from zog.host_install.state_contract import StateError, canonical, digest
from zog.host_install.state_inspect import directory
from zog.host_install.state_provision import prepare_tree
from zog.host_install.state_initialize import (authorize, coordinate, authorization,
    bind_fresh_identity, fresh_identity_binding)

BUNDLE = __import__("json").loads((Path(__file__).resolve().parents[1]/
    "examples/state-contract-v1/bundle.json").read_text())
BOOT = "11111111-2222-4333-8444-555555555555"
HOST = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
FINGERPRINT = "a"*64

class Context:
    def __init__(self, root):
        self.fd = directory(str(root))
        self.bundle = copy.deepcopy(BUNDLE)
        self.bundle["bootstrap"]["state"]["identity_directory"] = str(root/"host-discover/identity")
    def recheck(self): pass
    def close(self): os.close(self.fd)


def test_bind_fresh_identity_after_durable_consumption():
    if os.geteuid(): pytest.skip("actual root-owned filesystem required")
    with tempfile.TemporaryDirectory(dir="/var/lib",prefix="zog-fresh-binding-") as name:
        root=Path(name);root.chmod(0o755)
        c=Context(root)
        try:
            prepare_tree(c,c.bundle["bootstrap"]["state"]["state_volume_id"],service_ids=(0,0,0,0))
            calls=[]
            def worker(action, auth, receipt):
                calls.append(action)
                if action == "prepare":
                    return dict(schema=1,kind="zog-identity-receipt",
                        authorization_sha256=hashlib.sha256(canonical(auth)+b"\n").hexdigest(),
                        authorization_id=auth["authorization_id"],
                        installation_id=auth["installation_id"],
                        state_volume_id=auth["state_volume_id"],fingerprint=FINGERPRINT)
                assert action=="load-existing"
                return receipt
            authorize(c,c.bundle["bootstrap"]["initialization"]["authorization_id"])
            result=coordinate(c,worker,service_ids=(0,0))
            ops=root/"host-install/operations"
            original=(ops/"identity-consumed.json").read_bytes()
            calls.clear()
            with pytest.raises(StateError):bind_fresh_identity(c,HOST,"b"*64,worker,BOOT)
            assert not (ops/"identity-binding.json").exists()
            chosen=bind_fresh_identity(c,HOST,FINGERPRINT,worker,BOOT)
            assert chosen["control_authorized"] is False
            assert calls==["load-existing", "load-existing"]
            binding=(ops/"identity-binding.json")
            record=__import__("json").loads(binding.read_bytes())
            assert record["host_uuid"]==HOST
            assert record["fingerprint"]==result["receipt"]["fingerprint"]
            assert record["consumption_sha256"]==digest(__import__("json").loads(original))
            assert binding.stat().st_mode&0o777==0o444
            assert (ops/"identity-consumed.json").read_bytes()==original
            assert bind_fresh_identity(c,HOST,FINGERPRINT,worker,BOOT)==chosen
            with pytest.raises(StateError):bind_fresh_identity(c,"ffffffff-bbbb-4ccc-8ddd-eeeeeeeeeeee",FINGERPRINT,worker,BOOT)
            assert binding.read_bytes()==canonical(record)
            binding.unlink()
            (ops/"identity-consumed.json").unlink()
            with pytest.raises(StateError):bind_fresh_identity(c,HOST,FINGERPRINT,worker,BOOT)
            assert not binding.exists()
        finally: c.close()


def test_fresh_binding_rejects_nonfresh_and_wrong_fingerprint():
    b=copy.deepcopy(BUNDLE)
    auth=authorization(b)
    receipt=dict(schema=1,kind="zog-identity-receipt",
        authorization_sha256=hashlib.sha256(canonical(auth)+b"\n").hexdigest(),
        authorization_id=auth["authorization_id"],installation_id=auth["installation_id"],
        state_volume_id=auth["state_volume_id"],fingerprint=FINGERPRINT)
    consumed=dict(schema=1,kind="zog-host-identity-consumption",receipt=receipt)
    assert fresh_identity_binding(b,HOST,FINGERPRINT,consumed,BOOT)["host_uuid"]==HOST
    with pytest.raises(StateError):fresh_identity_binding(b,HOST,"0"*64,consumed,BOOT)
    b["bootstrap"]["initialization"]["expected_host_uuid"]=HOST
    b["bootstrap"]["initialization"]["expected_fingerprint"]=FINGERPRINT
    with pytest.raises(StateError):fresh_identity_binding(b,HOST,FINGERPRINT,consumed,BOOT)

def test_identity_worker_uses_measured_isolated_no_bytecode_interpreter():
    from types import SimpleNamespace
    from unittest.mock import patch
    from zog.host_install.state_initialize import worker_process
    with patch("zog.host_install.state_initialize.subprocess.run",
               return_value=SimpleNamespace(returncode=0,stdout=b"{}")) as run:
        worker_process("load-existing",{"fixture":True},{"receipt":"fixture"})
    args=run.call_args.args[0]
    assert args[1:4]==["-I","-B","-m"] and args[4]=="zog.host_install.identity_worker"
    kw=run.call_args.kwargs
    assert kw["user"]==kw["group"]==970 and kw["extra_groups"]==[972,973]
    assert not any(k.startswith("PYTHON") for k in kw["env"])


def test_same_boot_live_binding_preserves_projection_and_consumption():
    if os.geteuid(): pytest.skip("root-owned disposable files required")
    from contextlib import contextmanager
    from unittest.mock import patch
    from zog.host_install import state_initialize as init
    from zog.host_install.state_inspect import directory
    with tempfile.TemporaryDirectory(dir="/var/lib",prefix="zog-identity-live-") as name:
        base=Path(name)
        state=base/"state";state.mkdir(mode=0o755)
        runtime=base/"run";runtime.mkdir(mode=0o755)
        entry=runtime/"host-install";entry.mkdir(mode=0o755)
        c=Context(state)
        try:
            prepare_tree(c,c.bundle["bootstrap"]["state"]["state_volume_id"],service_ids=(0,0,0,0))
            def worker(action, auth, receipt):
                if action=="prepare":
                    return dict(schema=1,kind="zog-identity-receipt",
                        authorization_sha256=hashlib.sha256(canonical(auth)+b"\n").hexdigest(),
                        authorization_id=auth["authorization_id"],
                        installation_id=auth["installation_id"],
                        state_volume_id=auth["state_volume_id"],fingerprint=FINGERPRINT)
                assert action=="load-existing"
                return receipt
            authorize(c,c.bundle["bootstrap"]["initialization"]["authorization_id"])
            result=coordinate(c,worker,service_ids=(0,0))
            original=(state/"host-install/operations/identity-consumed.json").read_bytes()
            boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            fd=directory(str(entry))
            try:
                init.publish_projection(fd,c.bundle,result,boot)
            finally: os.close(fd)
            original_projection=(entry/"identity-consumed.json").read_bytes()
            @contextmanager
            def installed():
                yield c
            real_directory=directory
            def selected_run(location):
                return real_directory(str(runtime) if location=="/run" else location)
            with patch("zog.host_install.state_inspect.directory",side_effect=selected_run), \
                 patch("zog.host_install.state_initialize.inspect_live",side_effect=installed), \
                 patch("zog.host_install.state_initialize.worker_process",side_effect=worker):
                with pytest.raises(StateError):
                    init.bind_fresh_identity_live(HOST,"b"*64)
                assert not (state/"host-install/operations/identity-binding.json").exists()
                selected=init.bind_fresh_identity_live(HOST,FINGERPRINT)
                assert selected["host_uuid"]==HOST and selected["control_authorized"] is False
                assert init.bind_fresh_identity_live(HOST,FINGERPRINT)==selected
                with pytest.raises(StateError):
                    init.bind_fresh_identity_live("ffffffff-bbbb-4ccc-8ddd-eeeeeeeeeeee",FINGERPRINT)
            assert (entry/"identity-consumed.json").read_bytes()==original_projection
            assert (state/"host-install/operations/identity-consumed.json").read_bytes()==original
        finally: c.close()
