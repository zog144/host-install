"""Disposable retained managed receipt evidence, with real non-root key readers."""
import copy
import json
import os
from pathlib import Path
import shutil
import tempfile
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from zog.host_identify import signatures
from zog.host_install import retained_managed_identity as r
from zog.host_install.state_contract import canonical, digest, StateError
from test_state_directory_runtime import BASE, directory_bundle


pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason="root fixture uses real service UIDs")


def record(folder, name, data, mode=0o600):
    p = folder / name
    p.write_bytes(canonical(data))
    p.chmod(mode)
    return os.open(p, os.O_RDONLY | os.O_NOFOLLOW)


def directory(path):
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)


def service_call(uid, gid, call):
    """Test-only fork; no production UID selection or private bytes returned."""
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read)
        try:
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            result = call()
            raw = canonical({"result": result})
        except BaseException as e:
            raw = canonical({"error": type(e).__name__ + ": " + str(e)})
        try:
            with os.fdopen(write, "wb") as pipe:
                pipe.write(raw)
        finally:
            os._exit(0)
    os.close(write)
    with os.fdopen(read, "rb") as pipe:
        value = json.load(pipe)
    _, status = os.waitpid(pid, 0)
    assert status == 0
    return value


class Context:
    def __init__(self, state, bundle):
        self.fd = directory(state)
        self.bundle = bundle
        self.state = state

    def recheck(self):
        assert r.inode(os.fstat(self.fd)) == r.inode(self.state.stat())


def make_identity(path, uid, gid, pem, binding):
    path.mkdir(mode=0o700)
    (path / "identity.pem").write_bytes(pem)
    (path / "binding.json").write_bytes(canonical(binding))
    (path / "key.lock").write_bytes(b"")
    (path / "registry-ca.pem").write_bytes(b"synthetic CA fixture")
    (path / "mirror-role.json").write_bytes(b"{}")
    for p in path.iterdir():
        p.chmod(0o600)
        os.chown(p, uid, gid)
    os.chown(path, uid, gid)


def test_receipt_source_and_final_real_key_proofs(tmp_path):
    run_case(tmp_path, False)


def test_cross_device_receipt_source_and_final_real_key_proofs(tmp_path):
    if not Path("/dev/shm").is_dir() or tmp_path.stat().st_dev == Path("/dev/shm").stat().st_dev:
        pytest.fail("Linux root CI requires a second filesystem for real cross-device coverage")
    run_case(tmp_path, True)


def run_case(tmp_path, cross):
    key = Ed25519PrivateKey.generate()
    fp = signatures.fingerprint(key.public_key())
    identity = {"host_id": str(uuid.uuid4()), "fingerprint": fp}
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    bundle = copy.deepcopy(BASE) if cross else directory_bundle()
    b = bundle["bootstrap"]
    b["mode"] = "existing"
    b["initialization"].update(expected_host_uuid=identity["host_id"], expected_fingerprint=fp)
    bundle["installation"]["operation"] = "migration"
    b["installation_record"]["sha256"] = digest(bundle["installation"])
    pin = {"schema": 1, "kind": "zog-managed-station-binding", **identity,
           "installation_id": b["installation_id"],
           "state_volume_id": b["state"]["state_volume_id"],
           "authority_id": b["control_authority"]["authority_id"],
           "registry_id": b["registries"][0]["registry_id"],
           "origin": b["registries"][0]["origin"], "station_key_id": "a"*64}
    original = tmp_path / "original"
    make_identity(original, 991, 991, pem, identity)
    source_fd = directory(original)
    source = r.observe_identity(source_fd, 991, 991, **identity)
    plan = {"schema": 1, "kind": r.PLAN, "migration_id": str(uuid.uuid4()),
            "binding": r._binding(bundle, pin), "source": source,
            "move": "cross-device-copy" if cross else "rename",
            "public_key": signatures.public_text(key.public_key())}
    plan_fd = record(tmp_path, "plan.json", plan)
    station_fd = record(tmp_path, "station.json", pin, 0o444)
    approved = digest(plan)
    source_proof = service_call(991, 991, lambda: r.proof(
        source_fd, plan_fd, approved, phase="source"))
    assert "result" in source_proof, source_proof
    sp_fd = record(tmp_path, "source-proof.json", source_proof["result"])
    stage = tempfile.TemporaryDirectory(dir="/dev/shm" if cross else tmp_path)
    fds = [source_fd, plan_fd, station_fd, sp_fd]
    try:
        state = Path(stage.name)
        home = state / "host-discover"
        home.mkdir(mode=0o700)
        os.chown(home, r.UID, r.GID)
        final = home / "identity"
        if cross:
            # Fixture only: create exact separate copy before the old source
            # is retired. No production copy authority is exercised here.
            shutil.copytree(original, final)
        else:
            original.rename(final)
        for p in [final, *final.iterdir()]:
            os.chown(p, r.UID, r.GID)
        assert original.exists() == cross
        ctx = Context(state, bundle)
        fds.append(ctx.fd)
        final_fd = directory(final)
        fds.append(final_fd)
        journal = {"schema": 1, "kind": r.JOURNAL, "migration_id": plan["migration_id"],
                   "plan_sha256": approved, "status": "complete", "completed": r.STAGES,
                   "active": None}
        j_fd = record(tmp_path, "journal.json", journal)
        fds.append(j_fd)
        final_proof = service_call(r.UID, r.GID, lambda: r.proof(
            final_fd, plan_fd, approved, phase="final", journal_sha256=digest(journal)))
        assert "result" in final_proof, final_proof
        fp_fd = record(tmp_path, "final-proof.json", final_proof["result"])
        fds.append(fp_fd)

        def issue(**kw):
            return r.receipt_from_fds(ctx, final_fd, plan_fd, j_fd, station_fd, sp_fd,
                                      fp_fd, approved_plan_sha256=approved, **kw)

        receipt = issue()
        assert receipt["status"] == "consumed-retained"
        assert receipt["source"]["identity_inode"] == source["identity_inode"]
        assert (receipt["source"]["identity_inode"][0] !=
                receipt["final"]["identity_inode"][0]) == cross
        parent = tmp_path / "protected"
        parent.mkdir(mode=0o700)
        parent_fd = directory(parent)
        fds.append(parent_fd)
        r.publish_receipt(parent_fd, receipt)
        r.publish_receipt(parent_fd, receipt)
        rec_fd = os.open(parent / r.FILE, os.O_RDONLY | os.O_NOFOLLOW)
        fds.append(rec_fd)
        assert r._root_record(rec_fd) == receipt
        def admit():
            return r.validate_admission_fds(ctx, final_fd, rec_fd, plan_fd,
                j_fd, station_fd, sp_fd, fp_fd, approved_plan_sha256=approved)
        assert admit()["receipt_sha256"] == digest(receipt)
        assert not (final / "initialization.json").exists()
        assert not (final / "receipt.json").exists()
        assert not (final / "prepared-key.pem").exists()

        # Actual private key loader under the final service UID; the fixture
        # uses the already-open selected identity FD as canonical-path stand-in.
        from contextlib import contextmanager
        from unittest.mock import patch
        @contextmanager
        def fixture_directory(_):
            yield final_fd
        def load():
            with patch.object(r.initialization, "directory_fd", fixture_directory):
                loaded, binding = r.load_retained_managed_fd(
                    final_fd, rec_fd, bundle=bundle, station_binding=pin)
                assert signatures.fingerprint(loaded.public_key()) == fp
                return binding
        assert service_call(r.UID, r.GID, load) == {"result": identity}
        # Role-state atomic changes do not permanently invalidate key identity.
        (final / "mirror-role.json").write_bytes(b'{"updated":true}')
        assert admit()["managed_admission_authorized"] is False
        assert service_call(r.UID, r.GID, load) == {"result": identity}

        # An incomplete journal cannot issue a receipt even with valid proofs.
        (tmp_path / "journal.json").write_bytes(canonical(dict(journal, status="applying")))
        with pytest.raises(StateError, match="not durably complete"):
            issue()
        with pytest.raises(StateError, match="not durably complete"):
            admit()
        (tmp_path / "journal.json").write_bytes(canonical(journal))
        # Wrong station expectation / changed independently selected signer.
        foreign = dict(pin, station_key_id="b"*64)
        (tmp_path / "station.json").write_bytes(canonical(foreign))
        with pytest.raises(StateError, match="plan differs"):
            issue()
        (tmp_path / "station.json").write_bytes(canonical(pin))
        # Restore sidecar fixture before the immutable completion recheck.
        (final / "mirror-role.json").write_bytes(b"{}")
        assert issue() == receipt
        # A different key with same PEM length and inode cannot authenticate.
        other = Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        assert len(other) == len(pem)
        (final / "identity.pem").write_bytes(other)
        assert "error" in service_call(r.UID, r.GID, load)
        assert "error" in service_call(r.UID, r.GID, lambda: r.proof(
            final_fd, plan_fd, approved, phase="final", journal_sha256=digest(journal)))
        (final / "identity.pem").write_bytes(pem)
        # A root-issued receipt is only a consumed observation; no network or
        # service activation is exposed. A second receipt cannot replace it.
        with pytest.raises(StateError):
            r.publish_receipt(parent_fd, dict(receipt, move="foreign"))
    finally:
        for fd in reversed(fds):
            os.close(fd)
        stage.cleanup()
