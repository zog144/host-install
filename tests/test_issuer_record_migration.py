"""Disposable root-owned migration, actual protocol records and real flock."""
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import uuid

import pytest

# Companion imports are mandatory in the dedicated lane, not in unrelated
# host-install-only CI collection.
if not os.environ.get("ZOG_ROOT_CONTROL_SUCCESSOR"):
    pytest.skip("exact successor checked in dedicated migration lane",allow_module_level=True)

from zog.host_install import issuer_record_migration as m
from zog.host_install.state_contract import canonical,digest,StateError
from zog.host_identify import credential_delivery as cd
from zog.root_control import issuer_https_receiver as receiver
from zog.root_control import issuer_receiver_scope as scope

pytestmark=pytest.mark.skipif(os.geteuid()!=0,reason="disposable root-owned migration only")


def put(path,data=b""):
    path.write_bytes(data)
    path.chmod(0o600)
    return path


def op_records():
    vector=Path(os.environ["ZOG_ROOT_CONTROL_SUCCESSOR"])/"tests/fixtures/credential-delivery-v1-vector.json"
    v=json.loads(vector.read_bytes())
    a,req=v["authorization"],v["request"]
    old=cd.admit_request(cd.new_ledger(a),req)
    old["rotation_required"]=True
    cancel=dict(schema=cd.CANCEL_SCHEMA,**cd.binding(req),
                **{k:req[k] for k in ("credential_revision","authorization_id",
                    "authorization_revision","request_id")},
                cancel_id=str(uuid.uuid4()),reason="operator-request",
                created_at=v["time"],expires_at=v["time"]+60)
    ledger=cd.record_cancel(old,cancel)
    op=dict(schema=receiver._OPERATION_SCHEMA,request=req,delivery_metadata=None,
            phase="cancelled",profile_sha256="a"*64,authorization_sha256=digest(a),
            before_sha256=digest(old),ledger=ledger,ack_payload=cancel,
            send_payload=cancel,acknowledged=True)
    receiver._validate_operation(op)
    return a,ledger,op


@pytest.fixture
def target():
    with tempfile.TemporaryDirectory(prefix="zog-issuer-migration-",dir="/root") as tmp:
        root=Path(tmp)
        authority=root/"authority";authority.mkdir(mode=0o700)
        old_receipts=authority/"https-receipts";old_receipts.mkdir(mode=0o700)
        journal=root/"journal";journal.mkdir(mode=0o700)
        project=root/"project";project.mkdir(mode=0o700)
        state=project/"state";state.mkdir(mode=0o700)
        project_lock=put(state/"box-control.lock",b"project-lock")
        k=hashlib.sha256(str(project).encode()).hexdigest()
        names=dict(provision_lock=k+".lock",installed=k+".installed.json",
                   receiver_lock=k+".operation.json.lock",ledger=k+".credential-ledger.json",
                   operation=k+".operation.json")
        a,ledger,op=op_records()
        local_approval = dict(schema=receiver.credentials.SCHEMA,state="approved",
            project=str(project),certificate_id="station-web",assignment_id=str(uuid.uuid4()),
            assignment_revision=3,credential_id=str(uuid.uuid4()),credential_revision=4,
            zone_id="cloudflare_zone_01",zone_name="example.org",grant_id="b"*32,
            storage_id="c"*32,policy_sha256="d"*64,receipt_sha256="e"*64,
            expires_at=int(time.time())+3600)
        old={role:(authority if role in ("provision_lock","installed") else old_receipts)/name
             for role,name in names.items()}
        put(old["provision_lock"],b"original-provision")
        put(old["receiver_lock"],b"original-receiver")
        put(old["ledger"],canonical(ledger)+b"\n")
        put(old["operation"],canonical(op)+b"\n")
        new={role:(authority/"records"/k if role in ("provision_lock","installed")
                   else old_receipts/k)/name for role,name in names.items()}
        fds=[os.open(p,os.O_RDONLY|os.O_DIRECTORY) for p in (authority,journal)]
        fds.append(os.open(project_lock,os.O_RDWR))
        plan=dict(schema=1,kind=m.SCHEMA,migration_id=str(uuid.uuid4()),
                  **{n:a[n] for n in ("host_id","installation_id","state_volume_id")},
                  project=str(project),authority=m.inode(authority.stat()),
                  project_lock=m.inode(project_lock.stat()),entries={})
        def refresh():
            for role,p in old.items():
                plan["entries"][role]=({**m.inode(p.stat()),"size":p.stat().st_size,
                    "sha256":hashlib.sha256(p.read_bytes()).hexdigest()} if p.exists() else None)
        refresh()
        gates={"backing":True,"fence":True,"quiescent":True}
        def backing(_):m.check(gates["backing"],"fixture backing unavailable")
        def fenced(_):m.check(gates["fence"],"fixture maintenance fence unavailable")
        def quiet(_,data):
            m.check(gates["quiescent"],"fixture owner did not establish quiescence")
            if data["ledger"] is not None:cd.validate_ledger(data["ledger"])
            if data["operation"] is not None:receiver._validate_operation(data["operation"])
            if data["installed"] is not None:
                receiver.credentials._check_revision(data["installed"],local_approval)
                assert data["installed"]["status"]=="installed"
                assert receiver.credentials._matching(data["installed"],local_approval)
        def run(**kw):
            return m.execute(*fds,plan,digest(plan),verify_backing=backing,
                             verify_fenced=fenced,verify_quiescent=quiet,**kw)
        try:
            yield SimpleNamespace(root=root,authority=authority,journal=journal,project=project,
                lock=project_lock,k=k,plan=plan,old=old,new=new,refresh=refresh,run=run,
                gates=gates,authorization=a,operation=op,ledger=ledger,local_approval=local_approval)
        finally:
            for fd in fds:os.close(fd)


def check_side(t,side):
    selected=t.old if side=="old" else t.new
    other=t.new if side=="old" else t.old
    for role,pin in t.plan["entries"].items():
        assert not other[role].exists()
        if pin is None:
            assert not selected[role].exists()
        else:
            path=selected[role]
            assert m.inode(path.stat())=={k:pin[k] for k in ("dev","ino","uid","gid","mode")}
            assert hashlib.sha256(path.read_bytes()).hexdigest()==pin["sha256"]
    assert m.inode(t.lock.stat())==t.plan["project_lock"]


def interrupt(t,point):
    pid=os.fork()
    if pid==0:
        try:
            t.run(checkpoint=lambda p:os._exit(73) if p==point else None)
        except BaseException:
            os._exit(74)
        os._exit(75)
    _,status=os.waitpid(pid,0)
    assert os.waitstatus_to_exitcode(status)==73


@pytest.mark.parametrize("point",["before:intent.json","after:intent.json",
    "directory-staged:records","after:destinations.json","moved:provision_lock",
    "moved:receiver_lock","moved:ledger","moved:operation","before:epoch.json","after:epoch.json"])
def test_abrupt_exit_resumes_original_inodes(target,point):
    t=target
    interrupt(t,point)
    assert t.run()["status"]=="per-project-epoch-committed"
    check_side(t,"new")
    receipt=t.journal/"epoch.json"
    saved=receipt.read_bytes();ino=receipt.stat().st_ino
    assert t.run()["activation_authorized"] is False
    assert receipt.read_bytes()==saved and receipt.stat().st_ino==ino
    with pytest.raises(StateError):t.run(rollback=True)
    check_side(t,"new")


@pytest.mark.parametrize("point",["after:intent.json","moved:provision_lock",
                                  "moved:receiver_lock","moved:operation"])
def test_precommit_rollback_restores_actual_old_lock_inodes(target,point):
    t=target;interrupt(t,point)
    assert t.run(rollback=True)["status"]=="legacy-epoch-restored"
    assert t.run(rollback=True)["status"]=="legacy-epoch-restored"
    check_side(t,"old")
    with pytest.raises(StateError):t.run()


@pytest.mark.parametrize("role",["provision_lock","receiver_lock","project_lock"])
def test_separate_process_lock_contention(target,role):
    t=target
    path=t.lock if role=="project_lock" else t.old[role]
    read,write=os.pipe()
    release_r,release_w=os.pipe()
    pid=os.fork()
    if pid==0:
        os.close(read);os.close(release_w)
        handle=os.open(path,os.O_RDWR)
        fcntl.flock(handle,fcntl.LOCK_EX)
        os.write(write,b"1")
        os.read(release_r,1)
        os._exit(0)
    os.close(write);os.close(release_r)
    try:
        assert os.read(read,1)==b"1"
        with pytest.raises(StateError,match="busy"):t.run()
        assert not (t.journal/"intent.json").exists()
        check_side(t,"old")
    finally:
        os.write(release_w,b"1");os.close(release_w);os.close(read)
        os.waitpid(pid,0)
    assert t.run()["status"]=="per-project-epoch-committed"


@pytest.mark.parametrize("case",["pending","unacknowledged","wrong-ledger","new-dir",
    "replacement-lock","missing-lock","foreign-sidecar","wrong-backing","unfenced","uncertain"])
def test_refuses_unknown_or_nonquiescent_evidence(target,case):
    t=target
    if case=="pending":put(t.authority/(t.k+".pending.json"),b"{}")
    elif case=="unacknowledged":
        op=dict(t.operation,acknowledged=False);put(t.old["operation"],canonical(op));t.refresh()
    elif case=="wrong-ledger":
        ledger=dict(t.ledger,rotation_required=False);put(t.old["ledger"],canonical(ledger));t.refresh()
    elif case=="new-dir":t.new["provision_lock"].parent.mkdir(parents=True,mode=0o700)
    elif case=="replacement-lock":
        t.old["provision_lock"].rename(t.authority/"retained-old")
        put(t.old["provision_lock"],b"original-provision")
    elif case=="missing-lock":t.old["receiver_lock"].unlink()
    elif case=="foreign-sidecar":put(t.authority/("."+t.k+".unknown.pending"),b"{}")
    elif case=="wrong-backing":t.gates["backing"]=False
    elif case=="unfenced":t.gates["fence"]=False
    else:t.gates["quiescent"]=False
    with pytest.raises((StateError,OSError)):t.run()
    assert not (t.journal/"epoch.json").exists()
    assert not (t.journal/"intent.json").exists()


def test_retry_refuses_recreated_legacy_domain_and_postcommit_drift(target):
    t=target
    interrupt(t,"moved:provision_lock")
    put(t.old["provision_lock"],b"legacy second writer")
    with pytest.raises(StateError):t.run()
    assert t.old["provision_lock"].read_bytes()==b"legacy second writer"
    t.old["provision_lock"].unlink()  # fixture-only cleanup of injected attack
    t.run()
    put(t.new["ledger"],b"advanced")
    with pytest.raises(StateError):t.run()
    with pytest.raises(StateError):t.run(rollback=True)
    assert t.new["ledger"].read_bytes()==b"advanced"


def test_selected_receiver_consumes_migrated_lock_identities_and_live_authority(target,monkeypatch):
    t=target;t.run()
    monkeypatch.setattr(scope,"AUTH_ROOT",t.authority)
    runtime=t.root/"runtime";runtime.mkdir(mode=0o700)
    (runtime/"operations").mkdir(mode=0o700)
    monkeypatch.setattr(scope,"RUNTIME",runtime)
    approval=put(runtime/"approval.json",b"selected-runtime")
    a=t.authorization
    grant="b"*32;storage="c"*32;uid=12345;gid=12345
    dns=t.project/"state/mounts/persistent"/storage/"certificate-data/dns"
    dns.mkdir(parents=True,mode=0o700);os.chown(dns,uid,gid)
    profile=dict(project=str(t.project),host_id=a["host_id"],
                 installation_id=a["installation_id"],state_volume_id=a["state_volume_id"],
                 host_fingerprint=a["host_fingerprint"],grant_id=grant,storage_id=storage,consumer_uid=uid)
    authority_file=put(t.authority/"current-authorization.json",scope.canonical(a))
    value=dict(schema=scope.SCHEMA,operation="recover",operation_id=str(uuid.uuid4()),
               **{k:profile[k] for k in ("project","host_id","installation_id","state_volume_id",
                                        "host_fingerprint","grant_id","storage_id")},
               uid=uid,gid=gid,profile_sha256=scope.digest(scope.canonical(profile)),
               authorization_sha256=scope.digest(scope.canonical(a)),
               runtime_approval_sha256=scope.digest(approval.read_bytes()),
               request_id=t.operation["request"]["request_id"],identities={})
    paths=scope.paths(value)
    value["identities"]={k:scope.inode_identity(p.lstat()) for k,p in paths.items()}
    assert value["identities"]["provision_lock"]==m.inode(t.new["provision_lock"].stat())
    assert value["identities"]["receiver_lock"]==m.inode(t.new["receiver_lock"].stat())
    selection=put(scope.selection_path(t.project),scope.canonical(value))
    with scope.selected(SimpleNamespace(path=t.project),"recover",request_id=value["request_id"]):
        scope.check_live(SimpleNamespace(path=t.project),profile=profile,
                         authorization=json.loads(scope.read_protected(authority_file)),
                         request_id=value["request_id"])
        # Scope consumes freshly read bytes; protocol signature verification
        # is exercised separately in root-control's actual running receiver tests.
        replacement=put(t.authority/"replacement",scope.canonical(dict(a,status="revoked")))
        os.replace(replacement,authority_file)
        with pytest.raises(scope.ScopeHold):
            scope.check_live(SimpleNamespace(path=t.project),profile=profile,
                             authorization=json.loads(scope.read_protected(authority_file)))
    assert selection.read_bytes()==scope.canonical(value)
    check_side(t,"new")


@pytest.mark.parametrize("rollback",[False,True])
def test_retained_local_install_receipt_is_moved_not_rewritten(target,rollback):
    t=target
    original=receiver.credentials._receipt(t.local_approval,status="installed")
    put(t.old["installed"],canonical(original)+b"\n")
    t.refresh()
    interrupt(t,"moved:installed")
    result=t.run(rollback=rollback)
    assert result["activation_authorized"] is False
    check_side(t,"old" if rollback else "new")
    actual=(t.old if rollback else t.new)["installed"]
    assert json.loads(actual.read_bytes())==original


def directory_ids(t):
    return {(p.stat().st_dev,p.stat().st_ino) for p in (
        t.authority,t.authority/"records",t.authority/"records"/t.k,
        t.authority/"https-receipts",t.authority/"https-receipts"/t.k)}


@pytest.mark.parametrize("relative",["records","records/K","https-receipts/K"])
def test_directory_rename_before_parent_fsync_retry(target,monkeypatch,relative):
    from zog.host_install import state_io
    t=target
    selected=t.authority/relative.replace("K",t.k)
    parent=selected.parent
    real=state_io.rename_new
    pid=os.fork()
    if pid==0:
        def cut(fd,src,dst):
            real(fd,src,dst)
            if dst==selected.name and m.inode(os.fstat(fd))==m.inode(parent.stat()):
                os._exit(73)  # ensure_directory has not yet fsynced containing parent
        state_io.rename_new=cut
        try:t.run()
        except BaseException:os._exit(74)
        os._exit(75)
    _,status=os.waitpid(pid,0)
    assert os.waitstatus_to_exitcode(status)==73
    assert selected.is_dir()
    selected_id=m.inode(selected.stat())
    assert not (t.journal/"destinations.json").exists()
    assert not (t.journal/"epoch.json").exists()
    real_sync=os.fsync
    synced=set()
    def observe(fd):
        real_sync(fd)
        st=os.fstat(fd);synced.add((st.st_dev,st.st_ino))
    monkeypatch.setattr(os,"fsync",observe)
    def boundary(point):
        if point in ("before:destinations.json","before:epoch.json"):
            assert directory_ids(t)<=synced
            synced.clear()  # require a fresh barrier for the next publication
    assert t.run(checkpoint=boundary)["status"]=="per-project-epoch-committed"
    assert m.inode(selected.stat())==selected_id
    check_side(t,"new")
    synced.clear()
    assert t.run()["status"]=="per-project-epoch-committed"
    assert directory_ids(t)<=synced  # committed lost-reply readback too


@pytest.mark.parametrize("conflict",["matching","foreign","empty"])
def test_committed_epoch_rejects_any_rollback_intent(target,conflict):
    t=target;t.run()
    epoch=t.journal/"epoch.json"
    retained=epoch.read_bytes();ino=epoch.stat().st_ino
    value=(t.journal/"intent.json").read_bytes() if conflict=="matching" else (
        b'{"foreign":true}' if conflict=="foreign" else b"")
    put(t.journal/"rollback-intent.json",value)
    for rollback in (False,True):
        with pytest.raises(StateError):t.run(rollback=rollback)
    assert epoch.read_bytes()==retained and epoch.stat().st_ino==ino
    assert (t.journal/"rollback-intent.json").read_bytes()==value
    check_side(t,"new")
