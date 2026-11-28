"""Real transfer and rollback on disposable filesystems and actual service UIDs."""
import copy
import os
from pathlib import Path
import tempfile
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zog.host_identify import signatures
from zog.host_install import retained_managed_identity as r
from zog.host_install import retained_migration_executor as e
from zog.host_install.state_contract import canonical, digest, StateError
from zog.host_install.state_provision import layout_record, prepare_tree
from test_retained_managed_identity import Context, directory, make_identity, record, service_call
from test_state_directory_runtime import BASE, directory_bundle

pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason="actual service UID migration")


class Interrupted(BaseException):
    pass


@pytest.fixture(params=[False, True], ids=["directory-state", "different-device-state"])
def installation(request, tmp_path):
    cross = request.param
    if cross:
        assert Path("/dev/shm").stat().st_dev != tmp_path.stat().st_dev
    key = Ed25519PrivateKey.generate()
    fp = signatures.fingerprint(key.public_key())
    binding = {"host_id":str(uuid.uuid4()), "fingerprint":fp}
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    bundle = copy.deepcopy(BASE) if cross else directory_bundle()
    b = bundle["bootstrap"]
    b["mode"] = "existing"
    b["initialization"].update(expected_host_uuid=binding["host_id"], expected_fingerprint=fp)
    bundle["installation"]["operation"] = "migration"
    b["installation_record"]["sha256"] = digest(bundle["installation"])
    pin = {"schema":1, "kind":"zog-managed-station-binding", **binding,
           "installation_id":b["installation_id"], "state_volume_id":b["state"]["state_volume_id"],
           "authority_id":b["control_authority"]["authority_id"],
           "registry_id":b["registries"][0]["registry_id"],
           "origin":b["registries"][0]["origin"], "station_key_id":"a"*64}
    source = tmp_path / "legacy"
    source.mkdir(mode=0o700)
    custody = tmp_path / "custody"
    custody.mkdir(mode=0o700)
    make_identity(source / "identity", 991, 991, pem, binding)
    fds = [directory(source), directory(custody), directory(source / "identity")]
    witness = r.observe_identity(fds[2], 991, 991, **binding)
    plan = {"schema":1, "kind":r.PLAN, "migration_id":str(uuid.uuid4()),
            "binding":r._binding(bundle,pin), "source":witness,
            "move":"cross-device-copy" if cross else "rename",
            "public_key":signatures.public_text(key.public_key())}
    fds.extend([record(tmp_path,"plan.json",plan),record(tmp_path,"station.json",pin,0o444)])
    with tempfile.TemporaryDirectory(dir="/dev/shm" if cross else tmp_path) as d:
        state = Path(d)
        state.chmod(0o755)
        ctx = Context(state,bundle)
        fds.append(ctx.fd)
        # Actual selected layout publication; no synthetic prepared marker.
        # Simulate partial pending preparation record after a killed writer.
        pending = state / ".pending..zog-preparation.json"
        pending.write_bytes(layout_record(bundle,"zog-state-preparation")[:19])
        pending.chmod(0o444)
        prepare_tree(ctx,b["state"]["state_volume_id"],_verified_migration_stage=True)
        home = state / "host-discover"
        ops = state / "host-install" / "operations"
        assert not pending.exists()
        assert (state / ".zog-state.json").read_bytes() == canonical(bundle["marker"])
        assert (ops.parent / "installations" /
                (bundle["installation"]["record_id"] + ".json")).read_bytes() == canonical(bundle["installation"])
        guards = {"fenced":True,"installation":True}
        def fenced():
            if not guards["fenced"]:
                raise StateError("fixture-fence","not fenced")
        def configured():
            if not guards["installation"]:
                raise StateError("fixture-installation","not committed")
        def apply(**kw):
            return e.execute(ctx, fds[0], fds[1], fds[3], fds[4],
                             approved_plan_sha256=digest(plan),
                             verify_fenced=fenced, verify_installation=configured, **kw)
        config = tmp_path / "configuration"
        config.mkdir(mode=0o755)
        os.close(record(config,"managed-station-binding.json",pin,0o444))
        os.close(record(config,"managed-retained-selection.json",
                        {"schema":1,"kind":"zog-managed-retained-selection",
                         "migration_id":plan["migration_id"],"plan_sha256":digest(plan)},0o444))
        try:
            yield dict(config=config,cross=cross, source=source, custody=custody, home=home, ops=ops,
                       plan=plan, witness=witness, binding=binding, pem=pem, apply=apply,
                       ctx=ctx, guards=guards, pin=pin, station_fd=fds[4])
        finally:
            for fd in reversed(fds):
                os.close(fd)


def assert_committed(f):
    result = f["apply"]()
    assert result["status"] == "committed"
    assert result["fingerprint"] == f["binding"]["fingerprint"]
    assert result["service_started"] is False
    assert not (f["source"] / "identity").exists()
    final = f["home"] / "identity"
    assert final.is_dir()
    assert final.stat().st_uid == r.UID
    # Test-only comparison with original disposable fixture bytes.
    assert (final / "identity.pem").read_bytes() == f["pem"]
    assert (final.stat().st_dev != f["witness"]["identity_inode"][0]) == f["cross"]
    if not f["cross"]:
        assert [final.stat().st_dev, final.stat().st_ino] == f["witness"]["identity_inode"]
    else:
        old = f["custody"] / ("retained-" + f["plan"]["migration_id"]) / "original"
        assert [old.stat().st_dev, old.stat().st_ino] == f["witness"]["identity_inode"]
    committed = f["ops"] / e.COMMITTED
    receipt = (committed / r.FILE).read_bytes()
    from unittest.mock import patch
    from zog.host_install import state_admission as admission
    from zog.host_install import retained_admission_transport as wire
    with patch.object(wire, "directory", lambda _: directory(f["config"])):
        observation = admission.observe(f["ctx"])
        assert observation["receipt"]["receipt_sha256"] == digest(r.decode(receipt))
        assert observation["receipt"]["fingerprint"] == f["binding"]["fingerprint"]
        assert observation["receipt"]["installation_id"] == f["pin"]["installation_id"]
    assert f["apply"]() == result
    assert (committed / r.FILE).read_bytes() == receipt
    assert not (f["ops"] / e.PENDING).exists()
    assert set(p.name for p in final.iterdir()) == set(f["witness"]["entries"])
    with pytest.raises(StateError, match="cannot be rolled back"):
        f["apply"](rollback=True)


@pytest.mark.parametrize("point", ["source-proof-durable", "move", "ownership-durable",
                                    "identity-published", "final-proof-durable",
                                    "receipt-staged", "receipt-committed"])
def test_interruption_recovery(installation, point):
    f = installation
    if point == "move":
        point = "original-quarantined" if f["cross"] else "original-renamed"
    def stop(p):
        if p == point:
            raise Interrupted()
    with pytest.raises(Interrupted):
        f["apply"](checkpoint=stop)
    assert (f["ops"] / e.COMMITTED).exists() == (point == "receipt-committed")
    assert_committed(f)


@pytest.mark.parametrize("point", ["source-proof-durable","move","ownership-durable",
                                    "identity-published","receipt-staged"])
def test_precommit_rollback(installation, point):
    f = installation
    if point == "move":
        point = "original-quarantined" if f["cross"] else "original-renamed"
    def stop(p):
        if p == point:
            raise Interrupted()
    with pytest.raises(Interrupted):
        f["apply"](checkpoint=stop)
    assert f["apply"](rollback=True)["status"] == "rolled-back"
    assert f["apply"](rollback=True)["status"] == "rolled-back"
    old = f["source"] / "identity"
    assert [old.stat().st_dev, old.stat().st_ino] == f["witness"]["identity_inode"]
    assert old.stat().st_uid == 991 and (old / "identity.pem").read_bytes() == f["pem"]
    assert not (f["home"] / "identity").exists()
    assert not (f["ops"] / e.COMMITTED).exists()
    with pytest.raises(StateError, match="rolled back"):
        f["apply"]()


def test_refuses_foreign_destination_and_unfenced_or_uncommitted_install(installation):
    f = installation
    for name in f["guards"]:
        f["guards"][name] = False
        with pytest.raises(StateError):
            f["apply"]()
        f["guards"][name] = True
    dest = f["home"] / "identity"
    dest.mkdir(mode=0o700)
    (dest / "foreign").write_bytes(b"do not replace")
    with pytest.raises(StateError):
        f["apply"]()
    assert (dest / "foreign").read_bytes() == b"do not replace"
    assert (f["source"] / "identity").exists()
    assert not (f["ops"] / e.COMMITTED).exists()


def test_partial_copy_recovery(installation):
    f = installation
    if not f["cross"]:
        pytest.skip("cross-device copy only")
    def stop(p):
        if p == "original-quarantined":
            raise Interrupted()
    with pytest.raises(Interrupted):
        f["apply"](checkpoint=stop)
    stage = f["ops"] / e.TRANSFER / "identity"
    stage.mkdir(mode=0o700)
    os.chown(stage,991,991)
    p = stage / "identity.pem"
    # Fixture simulates a killed old-owner worker after writing a prefix.
    p.write_bytes(f["pem"][:17])
    p.chmod(0o600)
    os.chown(p,991,991)
    assert_committed(f)


def test_conflicting_partial_copy_holds(installation):
    f = installation
    if not f["cross"]:
        pytest.skip("cross-device copy only")
    def stop(p):
        if p == "original-quarantined":
            raise Interrupted()
    with pytest.raises(Interrupted):
        f["apply"](checkpoint=stop)
    stage = f["ops"] / e.TRANSFER / "identity"
    stage.mkdir(mode=0o700)
    os.chown(stage,991,991)
    p = stage / "identity.pem"
    p.write_bytes(b"foreign")
    p.chmod(0o600)
    os.chown(p,991,991)
    with pytest.raises(StateError, match="worker failed"):
        f["apply"]()
    assert p.read_bytes() == b"foreign"
    assert not (f["ops"] / e.COMMITTED).exists()
    assert f["apply"](rollback=True)["status"] == "rolled-back"


def test_partial_transfer_record_and_conflicting_prefix(installation):
    f = installation
    def stop(p):
        if p == "source-proof-durable":
            raise Interrupted()
    with pytest.raises(Interrupted):
        f["apply"](checkpoint=stop)
    tx = f["ops"] / e.TRANSFER
    proof = tx / "source-proof.json"
    raw = proof.read_bytes()
    proof.unlink()
    pending = tx / ".pending.source-proof.json"
    pending.write_bytes(b"foreign")
    pending.chmod(0o600)
    with pytest.raises(StateError):
        f["apply"]()
    assert pending.read_bytes() == b"foreign"
    assert (f["source"] / "identity").exists()
    pending.write_bytes(raw[:17])
    assert_committed(f)


def test_partial_ownership_transition_resumes_exact_inode(installation):
    f = installation
    point = "copy-witness-durable" if f["cross"] else "original-renamed"
    def stop(p):
        if p == point:
            raise Interrupted()
    with pytest.raises(Interrupted):
        f["apply"](checkpoint=stop)
    stage = f["ops"] / e.TRANSFER / "identity"
    key = stage / "identity.pem"
    before = key.stat().st_ino
    # Simulate a killed root writer after chown of one approved entry.
    os.chown(key,r.UID,r.GID)
    assert_committed(f)
    assert (f["home"] / "identity" / "identity.pem").stat().st_ino == before


@pytest.mark.parametrize("change", [None, ("LoadState","loaded"), ("ActiveState","active"),
    ("SubState","stop-sigterm"), ("Job","42"), ("MainPID","12"), ("ControlPID","13"),
    ("Id","other.service"), ("unexpected","value")])
def test_manager_requires_exact_persistent_mask_and_no_jobs(change):
    from zog.host_install.retained_migration_live import verify_manager_state
    values = {"Id":"host-discover.service","LoadState":"masked","ActiveState":"inactive",
              "SubState":"dead","Job":"0","MainPID":"0","ControlPID":"0"}
    if change is not None:
        values[change[0]] = change[1]
    data = "\n".join(k+"="+v for k,v in values.items())+"\n"
    if change is None:
        verify_manager_state("host-discover.service",data)
        with pytest.raises(StateError):
            verify_manager_state("host-discover.service", data+"Job=0\n")
    else:
        with pytest.raises(StateError):
            verify_manager_state("host-discover.service",data)


def test_native_config_publication_exact_existing_records(installation, tmp_path, monkeypatch):
    from zog.host_install import retained_migration_live as native
    f = installation
    bundle = f["ctx"].bundle
    config_root = tmp_path / "native-etc"
    config_root.mkdir(mode=0o755)
    parent = config_root / "zog" / "host-install"
    parent.mkdir(parents=True,mode=0o755)
    expected = canonical(bundle["bootstrap"])
    pending = parent / ".pending.bootstrap.json"
    pending.write_bytes(expected[:25])
    pending.chmod(0o444)
    # The fixture does not change the real host's /etc or mount topology.
    monkeypatch.setattr(native,"protected_directory",lambda path,*args:directory(config_root))
    monkeypatch.setattr(native,"load_configuration",lambda:bundle)
    native._publish_config(bundle,f["pin"],f["plan"],digest(f["plan"]))
    assert not pending.exists()
    assert (parent / "bootstrap.json").read_bytes() == expected
    for name in ("accounts","installation"):
        assert (parent / (name+".json")).read_bytes() == canonical(bundle[name])
    native._publish_config(bundle,f["pin"],f["plan"],digest(f["plan"]))
    foreign = parent / "managed-station-binding.json"
    foreign.write_bytes(b"foreign")
    with pytest.raises(StateError):
        native._publish_config(bundle,f["pin"],f["plan"],digest(f["plan"]))
    assert foreign.read_bytes() == b"foreign"


@pytest.mark.parametrize("point", ["identity-published","receipt-committed"])
def test_actual_sigkill_of_installer_at_durable_boundary(installation, point):
    import signal
    f = installation
    pid = os.fork()
    if pid == 0:
        def stop(p):
            if p == point:
                os.kill(os.getpid(),signal.SIGKILL)
        try:
            f["apply"](checkpoint=stop)
        finally:
            os._exit(17)
    _, status = os.waitpid(pid,0)
    assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
    assert (f["ops"] / e.COMMITTED).exists() == (point == "receipt-committed")
    assert_committed(f)


def test_actual_copy_worker_death_after_partial_write(installation, monkeypatch):
    import signal
    f = installation
    if not f["cross"]:
        pytest.skip("cross-device copy only")
    real_write = os.pwrite
    def die(fd, data, offset):
        if len(data) > 1 and offset == 0:
            real_write(fd,data[:1],offset)
            os.fsync(fd)
            os.kill(os.getpid(),signal.SIGKILL)
        return real_write(fd,data,offset)
    # Only the original-owner child calls pwrite for the selected identity.
    # Parent retains the original protected witness and incomplete stage.
    with monkeypatch.context() as m:
        m.setattr(e.os,"pwrite",die)
        with pytest.raises(StateError,match="worker failed"):
            f["apply"]()
    assert not (f["ops"] / e.COMMITTED).exists()
    assert not (f["source"] / "identity").exists()
    assert_committed(f)


@pytest.mark.parametrize("point", ["rollback-intent","original-restored"])
def test_interrupted_rollback_is_idempotent(installation, point):
    f = installation
    def stop(p):
        if p == "identity-published":
            raise Interrupted()
    with pytest.raises(Interrupted):
        f["apply"](checkpoint=stop)
    def interrupt(p):
        if p == point:
            raise Interrupted()
    with pytest.raises(Interrupted):
        f["apply"](rollback=True,checkpoint=interrupt)
    assert f["apply"](rollback=True)["status"] == "rolled-back"
    assert (f["source"] / "identity" / "identity.pem").read_bytes() == f["pem"]
    assert not (f["ops"] / e.COMMITTED).exists()
    assert not (f["home"] / "identity").exists()


def substitute_key(path, original):
    """Same inode, length, owner and mode; only private key bytes change."""
    previous = path.stat()
    replacement = Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    assert len(replacement) == len(original) and replacement != original
    path.write_bytes(replacement)
    now = path.stat()
    assert (previous.st_dev, previous.st_ino, previous.st_size, previous.st_mode,
            previous.st_uid, previous.st_gid) == (
            now.st_dev, now.st_ino, now.st_size, now.st_mode, now.st_uid, now.st_gid)
    return replacement


def assert_unavailable(f):
    from unittest.mock import patch
    from zog.host_install import state_admission as admission
    from zog.host_install import retained_admission_transport as wire
    assert not (f["ops"] / e.COMMITTED).exists()
    with patch.object(wire, "directory", lambda _: directory(f["config"])):
        with pytest.raises((StateError, OSError)):
            admission.observe(f["ctx"])


@pytest.mark.parametrize("point", ["final-proof-durable", "receipt-staged"])
def test_retry_cannot_commit_historical_final_key_proof(installation, point):
    f = installation
    def stop(p):
        if p == point:
            raise Interrupted()
    with pytest.raises(Interrupted):
        f["apply"](checkpoint=stop)
    pending = f["ops"] / e.PENDING
    evidence = {p.name:p.read_bytes() for p in pending.iterdir()}
    final = f["home"] / "identity" / "identity.pem"
    altered = substitute_key(final, f["pem"])
    with pytest.raises(StateError, match="worker failed"):
        f["apply"]()
    assert_unavailable(f)
    assert {p.name:p.read_bytes() for p in pending.iterdir()} == evidence
    assert final.read_bytes() == altered
    assert not (f["source"] / "identity").exists()
    if f["cross"]:
        old = f["custody"] / ("retained-" + f["plan"]["migration_id"]) / "original"
        assert (old / "identity.pem").read_bytes() == f["pem"]
        assert [old.stat().st_dev,old.stat().st_ino] == f["witness"]["identity_inode"]
        assert f["apply"](rollback=True)["status"] == "rolled-back"
        assert (f["source"] / "identity" / "identity.pem").read_bytes() == f["pem"]
    else:
        with pytest.raises(StateError, match="worker failed"):
            f["apply"](rollback=True)
        assert not (f["source"] / "identity").exists()
    assert_unavailable(f)


@pytest.mark.parametrize("point", ["final-proof-durable", "receipt-staged"])
def test_fresh_unchanged_key_retry_preserves_durable_evidence(installation, point):
    f = installation
    def stop(p):
        if p == point:
            raise Interrupted()
    with pytest.raises(Interrupted):
        f["apply"](checkpoint=stop)
    pending = f["ops"] / e.PENDING
    evidence = {p.name:p.read_bytes() for p in pending.iterdir()}
    assert_committed(f)
    final = f["ops"] / e.COMMITTED
    assert all((final / name).read_bytes() == data for name,data in evidence.items())
    assert f["apply"]()["service_key_verified"] is True


def test_committed_readback_requires_current_key_not_just_receipt(installation):
    f = installation
    assert_committed(f)
    receipt = f["ops"] / e.COMMITTED / r.FILE
    before = receipt.read_bytes()
    key = f["home"] / "identity" / "identity.pem"
    substitute_key(key, f["pem"])
    with pytest.raises(StateError, match="worker failed"):
        f["apply"]()
    assert receipt.read_bytes() == before
    assert not (f["source"] / "identity").exists()


def test_cross_device_original_proof_rechecked_before_commit(installation):
    f = installation
    if not f["cross"]:
        pytest.skip("cross-device retained custody only")
    def stop(p):
        if p == "receipt-staged":
            raise Interrupted()
    with pytest.raises(Interrupted):
        f["apply"](checkpoint=stop)
    old = f["custody"] / ("retained-" + f["plan"]["migration_id"]) / "original"
    altered = substitute_key(old / "identity.pem", f["pem"])
    with pytest.raises(StateError, match="worker failed"):
        f["apply"]()
    assert_unavailable(f)
    assert (old / "identity.pem").read_bytes() == altered
    assert (f["home"] / "identity" / "identity.pem").read_bytes() == f["pem"]


def test_fresh_final_proof_at_commit_boundary_after_receipt_staged(installation):
    f = installation
    def corrupt(p):
        if p == "receipt-staged":
            substitute_key(f["home"] / "identity" / "identity.pem", f["pem"])
    with pytest.raises(StateError, match="worker failed"):
        f["apply"](checkpoint=corrupt)
    assert_unavailable(f)
