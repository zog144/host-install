"""Disposable real owner ledger and signed ACK journal durability tests."""
import base64
import hashlib
import json
import os
from types import SimpleNamespace
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from zog.host_identify import archive_credentials as ac, credential_delivery as cd
from zog.host_install import archive_ack_recovery as j
from zog.host_install import archive_provider_protected_ipc as ipc
from zog.host_install import archive_provider_receiver as owner
from test_archive_provider_receiver_owner import fixtures


def make_target(tmp_path, *, app_pid=None, begin_handoff=True):
    path,r,args,auth,authority,req=fixtures(tmp_path)
    r.claim(**args)
    scope=ac.provider_scope(args["scope"])
    policy=dict(schema=ipc.POLICY_SCHEMA,
                **{k:scope[k] for k in ("host_id","registry_id","scope_id","installation_id",
                                        "state_volume_id","consumer","purpose","credential_revision")},
                authority_revision=auth["revision"],app_uid=993,app_gid=993,app_pid=os.getpid() if app_pid is None else app_pid,
                app_source_sha256="sha256:"+"c"*64,boot_id=str(uuid.uuid4()),
                invocation_id=str(uuid.uuid4()))
    delivery=dict(schema=cd.DELIVERY_SCHEMA,request_id=req["request_id"],delivery_id=str(uuid.uuid4()),
                  authorization_id=auth["authorization_id"],authorization_revision=auth["revision"],
                  credential_id=auth["credential_id"],credential_revision=auth["credential_revision"],
                  consumer=ipc.CONSUMER,purpose=ipc.PURPOSE,issued_at=args["now"]-1,
                  expires_at=args["now"]+60,secret_format="base64",secret="dGVzdC1zZWNyZXQ=")
    transfer=dict(schema=ipc.TRANSFER_SCHEMA,action="deliver",
                  **{k:policy[k] for k in ipc._TRANSFER_POLICY_FIELDS},
                  request_id=req["request_id"],delivery_id=delivery["delivery_id"])
    signed=cd.sign_delivery(delivery,authority)
    dargs={k:args[k] for k in ("scope","expected_scope","signed_authorization",
                              "authority_public_key","expected_issuer","now")}
    r.verify_and_record_delivery(**dargs,request=req,signed_delivery=signed,
                                 original_policy=policy,original_transfer=transfer)
    if begin_handoff:r.begin_install_handoff(request=req,delivery=delivery,signed_delivery=signed)
    ledger=path/"archive-provider-ledger.json"
    original=ledger.read_bytes()
    evidence=json.loads(original)["original_ack_evidence"][req["request_id"]]
    attester=Ed25519PrivateKey.generate()
    public=attester.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    def identity(p):
        st=p.stat()
        return [st.st_dev,st.st_ino]
    pin=dict(schema=1,root=identity(path),lock=identity(path/"archive-provider.lock"),
             marker=identity(path/"archive-provider-lock-identity.json"),
             original_evidence_sha256=j.digest(evidence),attester_sha256=hashlib.sha256(public).hexdigest())
    gates={"custody":True,"live":True,"unused":True}
    def check_custody():j.need(gates["custody"],"fixture custody refused")
    def live(*_):j.need(gates["live"],"fixture live selection refused")
    def unused():j.need(gates["unused"],"fixture signer already used")
    def journal(custody=None):
        return j.ObservationJournal(owner.OfflineArchiveReceiver(path,enabled=True),pin,
             attester_public_key=public,verify_custody=check_custody,verify_live=live,custody=custody)
    opts=dict(policy=policy,expected_kind="installed",authority=dargs)
    def sign(challenge,number,*,unsigned=False,**changes):
        gates["unused"]=False
        body=dict(schema=ipc.ACK_SCHEMA,kind=opts["expected_kind"],
                  **{k:opts["policy"][k] for k in ("host_id","registry_id","scope_id","installation_id",
                    "state_volume_id","boot_id","invocation_id","credential_revision","authority_revision",
                    "app_source_sha256")},request_id=req["request_id"],delivery_id=delivery["delivery_id"],
                  sequence=number,fresh_nonce=challenge["nonce"],
                  witness=dict(status=opts["expected_kind"],installed_bytes_verified=opts["expected_kind"]=="installed"))
        body.update(changes)
        if unsigned:return body
        return dict(**body,signature_ed25519=base64.b64encode(
                     attester.sign(ipc.ACK_DOMAIN+ipc._canonical(body))).decode("ascii"))
    def unchanged():
        assert ledger.read_bytes()==original
        with pytest.raises(owner.ReceiverHold):
            r.begin_install_handoff(request=req,delivery=delivery,signed_delivery=signed)
    return SimpleNamespace(path=path,r=r,opts=opts,journal=journal,sign=sign,unchanged=unchanged,
        gates=gates,unused=unused,auth=auth,authority=authority,ledger=ledger,req=req,delivery=delivery,signed_delivery=signed,attester=attester)


@pytest.fixture
def target(tmp_path):
    return make_target(tmp_path)

def initialize(t):
    return t.journal().initialize_fresh(verify_unused_signer=t.unused)


def kill_at_replace(name, operation, after):
    """Actual child exit just before or after rename, before parent fsync."""
    real=os.replace
    pid=os.fork()
    if pid==0:
        def interrupted(src,dst,*args,**kwargs):
            if dst==name and not after:os._exit(73)
            real(src,dst,*args,**kwargs)
            if dst==name and after:os._exit(73)
        os.replace=interrupted
        try:operation()
        except BaseException:os._exit(74)
        os._exit(75)
    _,status=os.waitpid(pid,0)
    assert os.waitstatus_to_exitcode(status)==73


@pytest.mark.parametrize("after",[False,True])
def test_challenge_publication_recovery(target,after):
    t=target;initialize(t)
    kill_at_replace(j.NAME,lambda:t.journal().begin(**t.opts),after)
    summary=t.journal().inspect()
    old=summary["pending_nonce"]
    assert bool(old)==after
    if old:
        with pytest.raises(owner.ReceiverHold,match="pending"):t.journal().begin(**t.opts)
        t.journal().retire_pending()
    new=t.journal().begin(**t.opts)
    assert new["nonce"]!=old and new["minimum_sequence"]==1
    if old:
        with pytest.raises(ipc.ArchiveIpcHold):
            t.journal().accept(ack=t.sign({"nonce":old},9),**t.opts)
    result=t.journal().accept(ack=t.sign(new,10),**t.opts)
    assert result["last_accepted"]==10 and result["accepted_count"]==1
    assert not result["receipt_promotion_authorized"] and not result["redelivery_authorized"]
    t.unchanged()


@pytest.mark.parametrize("after",[False,True])
def test_highwater_and_audit_atomic_on_restart(target,after,monkeypatch):
    t=target;initialize(t)
    first=t.journal().begin(**t.opts)
    t.journal().accept(ack=t.sign(first,3),**t.opts)
    c=t.journal().begin(**t.opts);ack=t.sign(c,5)
    kill_at_replace(j.NAME,lambda:t.journal().accept(ack=ack,**t.opts),after)
    synced=[];real=os.fsync
    def track(fd):synced.append(j.inode(fd));real(fd)
    monkeypatch.setattr(os,"fsync",track)
    observed=t.journal().inspect()
    assert [t.path.stat().st_dev,t.path.stat().st_ino] in synced
    if after:
        assert observed["last_accepted"]==5 and observed["accepted_count"]==2
        assert observed["pending_nonce"] is None
        with pytest.raises(owner.ReceiverHold):t.journal().accept(ack=ack,**t.opts)
    else:
        assert observed["last_accepted"]==3 and observed["accepted_count"]==1
        assert observed["pending_nonce"]==c["nonce"]
        t.journal().retire_pending()
    fresh=t.journal().begin(**t.opts)
    assert fresh["minimum_sequence"]==observed["last_accepted"]+1
    with pytest.raises(ipc.ArchiveIpcHold):t.journal().accept(ack=ack,**t.opts)
    with pytest.raises(ipc.ArchiveIpcHold):
        t.journal().accept(ack=t.sign(fresh,observed["last_accepted"]),**t.opts)
    assert t.journal().accept(ack=t.sign(fresh,6),**t.opts)["last_accepted"]==6
    t.unchanged()


@pytest.mark.parametrize("after",[False,True])
def test_receipt_boundary_remains_inspect_only(target,after):
    t=target;initialize(t)
    c=t.journal().begin(**t.opts)
    t.journal().accept(ack=t.sign(c,1),**t.opts)
    receipt=dict(schema=cd.RECEIPT_SCHEMA,**ac.provider_binding(t.opts["authority"]["scope"]),
                 credential_revision=t.req["credential_revision"],authorization_id=t.req["authorization_id"],
                 authorization_revision=t.req["authorization_revision"],request_id=t.req["request_id"],
                 delivery_id=t.delivery["delivery_id"],receipt_id=str(uuid.uuid4()),
                 outcome="installed",installed_at=t.opts["authority"]["now"])
    # Independent witness is synthetic here; ACK journal cannot promote.
    def terminal():
        t.r.record_receipt(receipt=receipt,request=t.req,delivery=t.delivery,
                           now=t.opts["authority"]["now"],verify_installed_receipt=lambda *_:True)
    kill_at_replace("archive-provider-ledger.json",terminal,after)
    obs=t.journal().inspect()
    assert obs["last_accepted"]==1 and obs["accepted_count"]==1
    assert obs["receiver_phase"]==("installed" if after else "installing")
    assert obs["receipt_id"]==(receipt["receipt_id"] if after else None)
    assert not obs["receipt_promotion_authorized"] and not obs["redelivery_authorized"]
    fresh=t.journal().begin(**t.opts)
    assert t.journal().accept(ack=t.sign(fresh,2),**t.opts)["last_accepted"]==2
    assert t.journal().inspect()["receipt_id"]==obs["receipt_id"]


def test_current_authority_and_boot_change_require_new_challenge(target):
    t=target;initialize(t)
    old=t.journal().begin(**t.opts);ack=t.sign(old,1)
    t.opts["policy"]["boot_id"]=str(uuid.uuid4())
    with pytest.raises(owner.ReceiverHold,match="context changed"):
        t.journal().accept(ack=ack,**t.opts)
    t.journal().retire_pending()
    new=t.journal().begin(**t.opts)
    t.journal().accept(ack=t.sign(new,2),**t.opts)
    third=t.journal().begin(**t.opts)
    newer=dict(t.auth,revision=t.auth["revision"]+1)
    t.opts["authority"]["signed_authorization"]=cd.sign_authorization(newer,t.authority)
    t.opts["policy"]["authority_revision"]+=1
    t.r.refresh_observation_authority(policy=t.opts["policy"],**t.opts["authority"])
    with pytest.raises(owner.ReceiverHold,match="context changed"):
        t.journal().accept(ack=t.sign(third,3),**t.opts)
    t.journal().retire_pending()
    fresh=t.journal().begin(**t.opts)
    assert t.journal().accept(ack=t.sign(fresh,4),**t.opts)["last_accepted"]==4
    old_history=json.loads(t.ledger.read_bytes())["original_ack_evidence"]
    assert len(old_history)==1 and next(iter(old_history.values()))["policy"]["authority_revision"]==t.auth["revision"]


@pytest.mark.parametrize("case",["missing","tampered-highwater","tampered-audit","hardlink","fifo",
                                  "lock","marker","custody","live","legacy"])
def test_no_silent_reset_or_foreign_custody(target,case):
    t=target;p=t.path/j.NAME
    if case=="legacy":
        (t.path/"ack-highwater.json").write_text('{"last_accepted":6,"pending_nonce":null}')
        with pytest.raises(owner.ReceiverHold,match="existing"):initialize(t)
        assert not p.exists();return
    initialize(t)
    c=t.journal().begin(**t.opts);t.journal().accept(ack=t.sign(c,3),**t.opts)
    if case=="missing":p.unlink()
    elif case in ("tampered-highwater","tampered-audit"):
        value=json.loads(p.read_bytes())
        if case=="tampered-highwater":value["last_accepted"]=2
        else:value["events"][0]["ack"]["sequence"]=4
        p.write_bytes(ipc._canonical(value))
    elif case=="hardlink":os.link(p,t.path/"alias")
    elif case=="fifo":p.unlink();os.mkfifo(p,0o600)
    elif case in ("lock","marker"):
        name="archive-provider.lock" if case=="lock" else "archive-provider-lock-identity.json"
        selected=t.path/name;selected.rename(t.path/"retained")
        selected.write_bytes((t.path/"retained").read_bytes());selected.chmod(0o600)
    else:t.gates[case]=False
    with pytest.raises((owner.ReceiverHold,ipc.ArchiveIpcHold,OSError)):
        t.journal().begin(**t.opts)
    if case=="missing":
        with pytest.raises(owner.ReceiverHold,match="already used"):initialize(t)
    if case not in ("lock","marker"):
        t.unchanged()


@pytest.fixture
def guarded_target():
    from pathlib import Path
    import tempfile
    from zog.host_install import archive_state_lock_custody as c
    if os.geteuid()!=0:
        pytest.skip("root-owned disposable STATE ancestry fixture")
    with tempfile.TemporaryDirectory(dir="/var/lib",prefix="zog-ack-custody-") as base:
        os.chmod(base,0o711)
        state=Path(base)/"state";state.mkdir(mode=0o755)
        t=make_target(state)
        app_root=state/"app";app_root.mkdir(mode=0o700);os.chown(app_root,993,993)
        app=app_root/"provider-credentials";app.mkdir(mode=0o700);os.chown(app,993,993)
        lock=app/"original-application.lock";lock.write_bytes(b"");lock.chmod(0o600);os.chown(lock,993,993)
        paths={str(p) for leaf in (t.path,lock) for p in (leaf,*leaf.parents)}
        pin=dict(schema=1,state=str(state),backend="root-directory",owner=str(t.path),
                 app_lock=str(lock),app_uid=993,app_gid=993,
                 identities={p:c.identity(os.lstat(p)) for p in paths})
        gates={"backing":True}
        def backing():j.need(gates["backing"],"fixture backing denied")
        custody=c.StateLockCustody(pin,j.digest(pin),verify_backing=backing)
        yield t,custody,lock,pin,gates


def test_combined_observe_holds_original_app_lock_and_retires_pending(guarded_target):
    import fcntl
    t,c,lock,_,_=guarded_target
    jnl=t.journal(c)
    jnl.initialize_fresh(verify_unused_signer=t.unused)
    def attest(challenge):
        fd=os.open(lock,os.O_RDONLY)
        try:
            with pytest.raises(BlockingIOError):fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        finally:os.close(fd)
        return t.sign(challenge,2)
    with pytest.raises(owner.ReceiverHold,match="combined observe"):
        jnl.begin(**t.opts)
    assert jnl.observe(**t.opts,attest=attest)["last_accepted"]==2
    t.unchanged()
    def lost(challenge):raise OSError("simulated signer loss")
    with pytest.raises(OSError):jnl.observe(**t.opts,attest=lost)
    assert jnl.inspect()["pending_nonce"]
    jnl.retire_pending()
    assert jnl.observe(**t.opts,attest=lambda ch:t.sign(ch,4))["last_accepted"]==4


@pytest.mark.parametrize("damage",["app-lock","ancestor","symlink","hardlink","backing","busy"])
def test_state_custody_denies_substitution_before_signature(guarded_target,damage):
    import fcntl
    t,c,lock,_,gates=guarded_target
    jnl=t.journal(c)
    jnl.initialize_fresh(verify_unused_signer=t.unused)
    hold=None
    if damage=="app-lock":
        lock.rename(lock.with_name("retained"));lock.write_bytes(b"");lock.chmod(0o600);os.chown(lock,993,993)
    elif damage=="ancestor":
        app=lock.parent;app.rename(app.with_name("retained"));app.mkdir(mode=0o700);os.chown(app,993,993)
        lock.write_bytes(b"");lock.chmod(0o600);os.chown(lock,993,993)
    elif damage=="symlink":
        lock.rename(lock.with_name("retained"));lock.symlink_to(lock.with_name("retained"))
    elif damage=="hardlink":os.link(lock,lock.with_name("alias"))
    elif damage=="backing":gates["backing"]=False
    elif damage=="busy":
        hold=os.open(lock,os.O_RDONLY);fcntl.flock(hold,fcntl.LOCK_EX)
    try:
        with pytest.raises((owner.ReceiverHold,OSError)):
            jnl.observe(**t.opts,attest=lambda ch:pytest.fail("signer invoked despite custody hold"))
        assert json.loads((t.path/j.NAME).read_bytes())["events"]==[]
        t.unchanged()
    finally:
        if hold is not None:os.close(hold)


def test_custody_rechecked_after_witness_before_ack(guarded_target):
    t,c,lock,_,_=guarded_target
    jnl=t.journal(c);jnl.initialize_fresh(verify_unused_signer=t.unused)
    def attest(ch):
        ack=t.sign(ch,1)
        lock.rename(lock.with_name("retained"));lock.write_bytes(b"")
        lock.chmod(0o600);os.chown(lock,993,993)
        return ack
    with pytest.raises(owner.ReceiverHold):
        jnl.observe(**t.opts,attest=attest)
    journal=json.loads((t.path/j.NAME).read_bytes())
    assert journal["last_accepted"]==0 and journal["events"][0]["status"]=="pending"
    t.unchanged()


@pytest.mark.parametrize("damage",["false-receipt","false-installed"])
def test_inconsistent_owner_terminal_readback_holds(target,damage):
    t=target;initialize(t)
    state=json.loads(t.ledger.read_bytes())
    state["receipt_id"]=str(uuid.uuid4())
    if damage=="false-installed":state["phase"]="installed"
    t.ledger.write_bytes(ipc._canonical(state))
    with pytest.raises(owner.ReceiverHold,match="terminal receipt"):
        t.journal().inspect()


@pytest.fixture
def joined_signer(guarded_target):
    t,c,lock,_,_=guarded_target
    return _join_signer(t,c,lock)


def _join_signer(t,c,lock):
    import importlib.util
    from pathlib import Path
    selected=os.environ.get("ZOG_ARCHIVE_SIGNER_SOURCE")
    if not selected:
        if os.environ.get("REQUIRE_ARCHIVE_SIGNER")=="1":
            pytest.fail("exact signer checkout required")
        pytest.skip("exact companion signer lane")
    spec=importlib.util.spec_from_file_location("selected_signer",Path(selected)/"tools/archive_provider_signer_journal.py")
    signer=importlib.util.module_from_spec(spec);spec.loader.exec_module(signer)
    jnl=t.journal(c)
    path=t.path.parent/"signer";path.mkdir(mode=0o700)
    (path/signer.LOCK).touch(mode=0o600)
    state=json.loads(t.ledger.read_bytes())
    transfer=state["original_ack_evidence"][t.req["request_id"]]["transfer"]
    from cryptography.hazmat.primitives.serialization import PrivateFormat,NoEncryption
    key=path/signer.KEY;key.write_bytes(t.attester.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()));key.chmod(0o600)
    pin=dict(schema=signer.PIN_SCHEMA,directory=str(path),root=signer.identity(path.stat()),
             state=str(path.parent),state_identity=signer.identity(path.parent.stat()),backend="root-directory",key=signer.identity(key.stat()),
             lock=signer.identity((path/signer.LOCK).stat()),attester_sha256=hashlib.sha256(jnl.key).hexdigest(),
             original_transfer_sha256=signer.digest(transfer))
    def custody(**fds):
        assert signer.identity(os.fstat(fds["state_fd"]))==pin["state_identity"]
        assert signer.identity(os.fstat(fds["key_fd"]))==pin["key"]
        assert signer.identity(os.fstat(fds["lock_fd"]))==pin["lock"]
    sig=signer.SignerJournal(path,pin,signer.digest(pin),public_key=jnl.key,verify_custody=custody)
    sig.initialize_fresh(verify_unused_key=t.unused)
    jnl.initialize_fresh(verify_unused_signer=t.unused)
    return t,jnl,sig,signer,lock


def test_exact_signer_integration_with_recovered_prepublication(joined_signer):
    t,jnl,sig,s,lock=joined_signer
    def witness(ch,n,scope):
        import fcntl
        for path in (t.path,t.path/"archive-provider.lock",lock):
            fd=os.open(path,os.O_RDONLY)
            try:
                with pytest.raises(BlockingIOError):fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:os.close(fd)
        assert os.fstat(scope.app_directory_fd).st_ino==lock.parent.stat().st_ino
        return t.sign(ch,n,unsigned=True)
    opts=dict(**t.opts,signer=sig)
    kill_at_replace(s.NAME,lambda:jnl.observe_signer(**opts,witness=witness),False)
    assert jnl.inspect()["pending_nonce"]
    with pytest.raises(s.SignerHold):sig.inspect()
    jnl.recover_signer_publication(**opts)
    assert sig.inspect()["high_water"]==1
    assert jnl.inspect()["retired_count"]==1
    assert jnl.observe_signer(**opts,witness=witness)["last_accepted"]==2
    t.unchanged()


def original_receipt(t,lock):
    from pathlib import Path
    receipt=dict(schema=cd.RECEIPT_SCHEMA,**ac.provider_binding(t.opts["authority"]["scope"]),
                 credential_revision=t.req["credential_revision"],authorization_id=t.req["authorization_id"],
                 authorization_revision=t.req["authorization_revision"],request_id=t.req["request_id"],
                 delivery_id=t.delivery["delivery_id"],receipt_id=str(uuid.uuid4()),
                 outcome="installed",installed_at=t.opts["authority"]["now"])
    path=lock.parent/"original-receipt.json"
    path.write_bytes(ipc._canonical(receipt));path.chmod(0o600);os.chown(path,993,993)
    return receipt,path


@pytest.mark.parametrize("name",["archive-terminal-recovery.json","archive-provider-ledger.json"])
@pytest.mark.parametrize("after",[False,True])
def test_terminal_recovery_preserves_exact_receipt_across_rename(joined_signer,name,after):
    from zog.host_install import archive_terminal_recovery as terminal
    t,jnl,sig,s,lock=joined_signer
    receipt,path=original_receipt(t,lock)
    inode=path.stat().st_ino
    def application(r,req,delivery,guard):
        # Synthetic application owner; verify the actual original receipt
        # descriptor in the actual selected directory. No app writes.
        f=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=guard.app_directory_fd)
        try:
            guard.verify_app_member(f,path.name)
            assert os.fstat(f).st_ino==inode and r==receipt
        finally:os.close(f)
    args=dict(policy=t.opts["policy"],authority=t.opts["authority"],signer=sig,
              witness=lambda ch,n,guard:t.sign(ch,n,unsigned=True),request=t.req,signed_delivery=t.signed_delivery,
              receipt_name=path.name,approved_receipt_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
              verify_application=application)
    original=json.loads(t.ledger.read_bytes())["original_ack_evidence"]
    kill_at_replace(name,lambda:terminal._recover(jnl,**args),after)
    result=terminal._recover(jnl,**args)
    assert result["receipt_id"]==receipt["receipt_id"] and not result["redelivery_authorized"]
    state=json.loads(t.ledger.read_bytes())
    assert state["receipt_id"]==receipt["receipt_id"] and state["original_ack_evidence"]==original
    retained=t.ledger.read_bytes();owner_inode=t.ledger.stat().st_ino
    assert terminal._recover(jnl,**args)["receipt_id"]==receipt["receipt_id"]
    assert t.ledger.read_bytes()==retained and t.ledger.stat().st_ino==owner_inode
    assert path.stat().st_ino==inode


@pytest.mark.parametrize("damage",["receipt","app-hold","authority","partial-temp"])
def test_terminal_recovery_does_not_promote_ambiguous_application(joined_signer,damage):
    from zog.host_install import archive_terminal_recovery as terminal
    t,jnl,sig,s,lock=joined_signer
    receipt,path=original_receipt(t,lock)
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    def application(*_):
        j.need(damage!="app-hold","unresolved application publication")
    if damage=="receipt":path.write_bytes(b"{}")
    if damage=="authority":t.gates["live"]=False
    if damage=="partial-temp":
        p=t.path/("."+terminal.INTENT+".terminal-pending")
        p.write_bytes(b"{");p.chmod(0o600)
    with pytest.raises((owner.ReceiverHold,ipc.ArchiveIpcHold,ValueError)):
        terminal._recover(jnl,policy=t.opts["policy"],authority=t.opts["authority"],signer=sig,
              witness=lambda ch,n,guard:t.sign(ch,n,unsigned=True),request=t.req,signed_delivery=t.signed_delivery,
              receipt_name=path.name,approved_receipt_sha256=digest,verify_application=application)
    assert sig.inspect()["high_water"]==0
    t.unchanged()


@pytest.mark.parametrize("member",["archive-provider.lock","archive-provider-lock-identity.json",
                                   "archive-provider-ledger.json",j.NAME,"app-receipt"])
def test_same_device_bind_mount_is_not_original_open_file(guarded_target,member):
    import subprocess
    t,c,lock,_,_=guarded_target
    jnl=t.journal(c);jnl.initialize_fresh(verify_unused_signer=t.unused)
    if member=="app-receipt":
        _,path=original_receipt(t,lock)
    else:path=t.path/member
    if os.environ.get("REQUIRE_ARCHIVE_BIND_TESTS")!="1":
        pytest.skip("private mount namespace lane required")
    before=path.stat()
    # Bind file onto itself: dev/ino are identical, mount ID changes.
    subprocess.run(["mount","--bind",str(path),str(path)],check=True)
    try:
        assert (path.stat().st_dev,path.stat().st_ino)==(before.st_dev,before.st_ino)
        def witness(ch):
            f=os.open(path,os.O_RDONLY)
            try:
                # App file case uses actual held app-data scope below.
                return t.sign(ch,1)
            finally:os.close(f)
        if member=="app-receipt":
            with pytest.raises(owner.ReceiverHold):
                with jnl._locked() as scope:
                    g=scope[-1]
                    f=os.open(path.name,os.O_RDONLY,dir_fd=g.app_directory_fd)
                    try:g.verify_app_member(f,path.name)
                    finally:os.close(f)
        else:
            with pytest.raises(owner.ReceiverHold):jnl.observe(**t.opts,attest=witness)
    finally:subprocess.run(["umount",str(path)],check=True)
    t.unchanged()


@pytest.mark.parametrize("boundary",["before-parent-fsync","after-parent-fsync","lost-response"])
def test_terminal_recovery_after_sync_or_response_loss(joined_signer,boundary):
    from zog.host_install import archive_terminal_recovery as terminal
    t,jnl,sig,s,lock=joined_signer
    receipt,path=original_receipt(t,lock)
    args=dict(policy=t.opts["policy"],authority=t.opts["authority"],signer=sig,
              witness=lambda ch,n,guard:t.sign(ch,n,unsigned=True),request=t.req,signed_delivery=t.signed_delivery,
              receipt_name=path.name,approved_receipt_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
              verify_application=lambda *_:None)
    pid=os.fork()
    if pid==0:
        real=os.fsync
        root_inode=t.path.stat().st_ino
        def interrupted(fd):
            selected=(boundary!="lost-response" and os.fstat(fd).st_ino==root_inode and
                      json.loads(t.ledger.read_bytes())["phase"]=="installed")
            if selected and boundary=="before-parent-fsync":os._exit(73)
            real(fd)
            if selected and boundary=="after-parent-fsync":os._exit(73)
        os.fsync=interrupted
        try:terminal._recover(jnl,**args)
        except BaseException:os._exit(74)
        os._exit(73 if boundary=="lost-response" else 75)
    _,status=os.waitpid(pid,0)
    assert os.waitstatus_to_exitcode(status)==73
    retained=t.ledger.read_bytes();inode=t.ledger.stat().st_ino
    old=sig.inspect()["high_water"]
    recovered=terminal._recover(jnl,**args)
    assert recovered["receipt_id"]==receipt["receipt_id"] and recovered["sequence"]>old
    assert t.ledger.read_bytes()==retained and t.ledger.stat().st_ino==inode


@pytest.mark.parametrize("drift",["boot","signed-revocation","live"])
def test_terminal_recovery_denies_drift_during_signer_witness(joined_signer,drift):
    from zog.host_install import archive_terminal_recovery as terminal
    t,jnl,sig,s,lock=joined_signer
    receipt,path=original_receipt(t,lock)
    def witness(ch,n,guard):
        ack=t.sign(ch,n,unsigned=True)
        if drift=="boot":t.opts["policy"]["boot_id"]=str(uuid.uuid4())
        elif drift=="signed-revocation":
            newer=dict(t.auth,revision=t.auth["revision"]+1,status="revoked",
                       revoked_at=t.opts["authority"]["now"])
            t.opts["authority"]["signed_authorization"]=cd.sign_authorization(newer,t.authority)
            t.opts["policy"]["authority_revision"]=newer["revision"]
        else:t.gates["live"]=False
        return ack
    with pytest.raises((owner.ReceiverHold,ipc.ArchiveIpcHold,ValueError)):
        terminal._recover(jnl,policy=t.opts["policy"],authority=t.opts["authority"],signer=sig,
              witness=witness,request=t.req,signed_delivery=t.signed_delivery,
              receipt_name=path.name,approved_receipt_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
              verify_application=lambda *_:None)
    assert sig.inspect()["high_water"]==1
    assert jnl.inspect()["pending_nonce"]
    t.unchanged()


@pytest.mark.parametrize("damage",["same-bytes-key-replacement","foreign-witness"])
def test_exact_signer_integration_refuses_changed_key_or_payload(joined_signer,damage):
    t,jnl,sig,s,lock=joined_signer
    key=sig.path/s.KEY
    def witness(ch,n,scope):
        body=t.sign(ch,n,unsigned=True)
        if damage=="same-bytes-key-replacement":
            data=key.read_bytes()
            key.rename(key.with_name("retained-key"))
            key.write_bytes(data);key.chmod(0o600)
        else:
            body["request_id"]=str(uuid.uuid4())
        return body
    with pytest.raises((owner.ReceiverHold,s.SignerHold,ValueError,OSError)):
        jnl.observe_signer(**t.opts,signer=sig,witness=witness)
    state=json.loads((sig.path/s.NAME).read_bytes())
    assert state["high_water"]==1 and state["events"][-1]["ack"] is None
    assert jnl.inspect()["pending_nonce"]
    t.unchanged()


# Actual archive-mirror be7581dc writer and recovery, nonroot app process,
# root receiving owner, real sealed FD and exact same original app lock.
def _real_archive_modules():
    import django
    from django.conf import settings
    if not settings.configured:
        settings.configure(INSTALLED_APPS=["zog.archive_mirror"], SECRET_KEY="disposable")
        django.setup()
    from zog.archive_mirror import provider_credentials as provider
    from zog.archive_mirror import provider_fd_adapter as adapter
    return provider,adapter


def _drop_app_identity():
    os.setgroups([])
    os.setgid(993)
    os.setuid(993)


def _real_original_delivery(t,lock,after):
    import fcntl
    provider,adapter=_real_archive_modules()
    scope=t.opts["authority"]["scope"]
    selected=ac.provider_scope(scope)
    name=provider.original_receipt_name(selected,t.delivery["delivery_id"])
    read,write=os.pipe()
    # One sealed delivery only. Child crashes before or after the genuine
    # receipt publication, not by manufacturing a receipt or marker.
    fd=os.memfd_create("disposable-original-delivery",os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
    os.write(fd,cd.secret_bytes(t.delivery))
    fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_SHRINK|
                fcntl.F_SEAL_GROW|fcntl.F_SEAL_SEAL)
    pid=os.fork()
    if pid==0:
        os.close(read)
        try:
            _drop_app_identity()
            provider.configuration=lambda: {"root":str(lock.parent.parent),"collections":scope["collections"]}
            provider.lease=lambda: {"host_id":scope["host_id"],"desired":{
                "selected":True,"revision":scope["role_revision"]}}
            publish=provider._publish_original_receipt
            def interrupted(*args,**kwargs):
                if not after:os._exit(73)
                published,receipt=publish(*args,**kwargs)
                assert published==name
                # Original owner observes digest at publication time through
                # this synthetic authenticated parent/child channel, before
                # loss. It is not first computed by terminal recovery.
                os.write(write,hashlib.sha256(cd.canonical(receipt)).hexdigest().encode("ascii"))
                os._exit(73)
            provider._publish_original_receipt=interrupted
            metadata={k:v for k,v in t.delivery.items() if k not in ("secret","secret_format")}
            metadata["schema"]=adapter.METADATA_SCHEMA
            # Count actual entry into the original FD writer, not merely
            # construction of a delivery ID or an attempted dispatch.
            os.write(write,b"D")
            provider.install_verified_fd(scope,t.auth,t.req,metadata,fd,
                                        now=t.opts["authority"]["now"],enabled=True)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(74)
        os._exit(75)
    os.close(write)
    os.close(fd)
    with os.fdopen(read,"rb") as report:
        raw=report.read()
    _,status=os.waitpid(pid,0)
    assert os.waitstatus_to_exitcode(status)==73
    # The first byte is an independent writer-entry observation. The
    # remaining bytes are the original-time receipt pin, if published.
    assert raw[:1]==b"D" and len(raw)==(65 if after else 1)
    deliveries=[t.delivery["delivery_id"] for marker in raw[:1] if marker==ord("D")]
    raw=raw[1:]
    # Keep the original owner's pin OUTSIDE the app credential directory.
    pin=t.path/"original-fixture-receipt.sha256"
    if after:
        pin.write_bytes(raw);pin.chmod(0o600)
    return name,pin,deliveries


def _assert_recovery_counts(jnl,sig,deliveries,delivery_id,count):
    signer=sig.inspect()
    observation=jnl.inspect()
    assert signer["high_water"]==count
    assert observation["last_accepted"]==count
    assert observation["accepted_count"]==count
    assert observation["retired_count"]==0 and observation["pending_nonce"] is None
    assert [e["sequence"] for e in signer["events"]]==list(range(1,count+1))
    assert all(e["signed"] for e in signer["events"])
    nonces=[e["nonce"] for e in signer["events"]]
    assert len(set(nonces))==count
    assert deliveries==[delivery_id]
    return nonces


def _real_recovery_args(t,sig,name,digest):
    return dict(policy=t.opts["policy"],authority=t.opts["authority"],signer=sig,
                witness=lambda ch,n,guard:t.sign(ch,n,unsigned=True),
                request=t.req,signed_delivery=t.signed_delivery,receipt_name=name,
                approved_receipt_sha256=digest)


@pytest.mark.parametrize("case",["before","after","wrong-digest","foreign-marker","foreign-lock"])
def test_real_archive_publication_recovery(joined_signer,case,monkeypatch):
    from zog.host_install import archive_terminal_recovery as terminal
    t,jnl,sig,s,lock=joined_signer
    original_lock=lock.stat().st_ino
    name,pin,deliveries=_real_original_delivery(t,lock,case!="before")
    assert lock.stat().st_ino==original_lock
    provider,_=_real_archive_modules()
    scope=ac.provider_scope(t.opts["authority"]["scope"])
    pending=lock.parent/provider._names(scope)[2]
    receipt=lock.parent/name
    assert pending.exists()
    members=[lock.parent/p for p in provider._names(scope)[:2]]
    if receipt.exists():members.append(receipt)
    snapshot=lambda:{p:(p.stat().st_ino,p.read_bytes()) for p in members}
    before=snapshot()
    _assert_recovery_counts(jnl,sig,deliveries,t.delivery["delivery_id"],0)
    observation_before=(t.path/j.NAME).read_bytes()
    digest=pin.read_text() if pin.exists() else "0"*64
    if case=="wrong-digest":digest="f"*64
    if case=="foreign-marker":
        altered=json.loads(pending.read_bytes());altered["delivery_id"]=str(uuid.uuid4())
        pending.write_bytes(cd.canonical(altered))
    if case=="foreign-lock":
        lock.rename(lock.with_name("retained-lock"))
        lock.touch(mode=0o600);os.chown(lock,993,993)
    pending_bytes=pending.read_bytes()
    pending_inode=pending.stat().st_ino
    args=_real_recovery_args(t,sig,name,digest)
    # Count any additional writer/transport entry as an attempted delivery,
    # and refuse immediately. The original child entry was counted above.
    def forbidden(*a,**k):
        deliveries.append("unexpected-redelivery")
        pytest.fail("second credential delivery attempted")
    monkeypatch.setattr(os,"memfd_create",forbidden)
    monkeypatch.setattr(provider,"install_verified_fd",forbidden)
    monkeypatch.setattr(ipc,"send_synthetic_fd_once",forbidden)
    if case!="after":
        if case=="before":
            with pytest.raises(owner.ReceiverHold,match="original receipt not published"):
                terminal._recover_original(jnl,**args)
        else:
            with pytest.raises((owner.ReceiverHold,ValueError,OSError)):
                terminal._recover_original(jnl,**args)
        assert pending.read_bytes()==pending_bytes and pending.stat().st_ino==pending_inode
        assert receipt.exists()==(case!="before")
        # A foreign lock must also prevent journal inspection. Compare the
        # original retained bytes instead of bypassing the custody gate.
        assert (t.path/j.NAME).read_bytes()==observation_before
        if case=="foreign-lock":
            assert sig.inspect()["high_water"]==0 and sig.inspect()["events"]==[]
            assert deliveries==[t.delivery["delivery_id"]]
        else:
            _assert_recovery_counts(jnl,sig,deliveries,t.delivery["delivery_id"],0)
        assert not (t.path/terminal.INTENT).exists()
        t.unchanged()
    else:
        report=terminal._recover_original(jnl,**args)
        assert report["receipt_id"]==json.loads(receipt.read_bytes())["receipt_id"]
        assert report["receipt_sha256"]==pin.read_text()
        assert report["redelivery_authorized"] is False
        assert not pending.exists()
        assert json.loads(t.ledger.read_bytes())["phase"]=="installed"
        retained=t.ledger.read_bytes()
        assert report["sequence"]==1
        first=_assert_recovery_counts(jnl,sig,deliveries,t.delivery["delivery_id"],1)
        retry=terminal._recover_original(jnl,**args)
        assert retry["receipt_id"]==report["receipt_id"] and retry["receipt_sha256"]==report["receipt_sha256"]
        assert retry["sequence"]==2 and retry["redelivery_authorized"] is False
        second=_assert_recovery_counts(jnl,sig,deliveries,t.delivery["delivery_id"],2)
        assert second[:1]==first and second[1]!=first[0]
        assert not pending.exists() and t.ledger.read_bytes()==retained
    assert snapshot()==before


def test_real_archive_publication_competing_revocation(joined_signer):
    import fcntl
    import select
    import signal
    from zog.host_install import archive_terminal_recovery as terminal
    t,jnl,sig,s,lock=joined_signer
    name,pin,deliveries=_real_original_delivery(t,lock,True)
    provider,_=_real_archive_modules()
    scope=t.opts["authority"]["scope"]
    now=t.opts["authority"]["now"]
    revoked=dict(t.auth,status="revoked",revision=t.auth["revision"]+1,revoked_at=now)
    envelope=cd.sign_authorization(revoked,t.authority)
    start_r,start_w=os.pipe()
    ready_r,ready_w=os.pipe()
    done_r,done_w=os.pipe()
    # Fork before the installer holds any owner/app/signer descriptor.
    pid=os.fork()
    if pid==0:
        os.close(start_w);os.close(ready_r);os.close(done_r)
        try:
            _drop_app_identity()
            provider.configuration=lambda: {"root":str(lock.parent.parent),"collections":scope["collections"]}
            real_flock=fcntl.flock
            def signal_flock(fd,mode):
                assert os.fstat(fd).st_ino==lock.stat().st_ino
                os.write(ready_w,b"R")
                return real_flock(fd,mode)
            fcntl.flock=signal_flock
            assert os.read(start_r,1)==b"S"
            provider.apply_signed_revocation(scope,envelope,t.authority.public_key(),
                expected_issuer=t.auth["issuer"],now=now)
            os.write(done_w,b"D")
            os._exit(0)
        except BaseException:
            import traceback
            traceback.print_exc()
            os._exit(1)
    os.close(start_r);os.close(ready_w);os.close(done_w)
    started=False
    args=_real_recovery_args(t,sig,name,pin.read_text())
    def witness(ch,n,guard):
        nonlocal started
        assert os.fstat(guard.app_lock_fd).st_ino==lock.stat().st_ino
        guard.verify_app_member(guard.app_lock_fd,provider.ORIGINAL_APP_LOCK)
        if not started:
            started=True
            os.write(start_w,b"S")
            assert select.select([ready_r],[],[],5)[0]
            assert os.read(ready_r,1)==b"R"
            assert not select.select([done_r],[],[],0.25)[0]
        return t.sign(ch,n,unsigned=True)
    args["witness"]=witness
    try:
        result=terminal._recover_original(jnl,**args)
        assert started and result["redelivery_authorized"] is False
        assert deliveries==[t.delivery["delivery_id"]] and result["sequence"]==1
        assert select.select([done_r],[],[],5)[0] and os.read(done_r,1)==b"D"
        _,status=os.waitpid(pid,0);pid=None
        assert os.waitstatus_to_exitcode(status)==0
        assert (lock.parent/provider._revocation_name(ac.provider_scope(scope))).exists()
    finally:
        if pid is not None:
            os.kill(pid,signal.SIGKILL);os.waitpid(pid,0)
        for fd in (start_w,ready_r,done_r):os.close(fd)


def test_real_archive_publication_rejects_historical_lock_pin(guarded_target):
    from zog.host_install import archive_state_lock_custody as c
    t,_,lock,pin,_=guarded_target
    old=lock.with_name("original.lock")
    lock.rename(old)
    pin["identities"][str(old)]=pin["identities"].pop(str(lock))
    pin["app_lock"]=str(old)
    with pytest.raises(owner.ReceiverHold,match="original archive application writer lock"):
        c.StateLockCustody(pin,j.digest(pin),verify_backing=lambda:None)


@pytest.mark.parametrize("defect",[None,"process","runtime","public-key","signer-pin",
                                  "state-pin","receipt-pin","lock-inode","backing"])
def test_real_archive_publication_selected_role(joined_signer,defect,monkeypatch):
    """Real app/signer/owner objects; synthetic supervisor process facts ONLY."""
    import copy
    import time
    from pathlib import Path
    from zog.host_install import archive_ack_recovery_role as role
    from zog.host_install import archive_original_receipt_pin as original_pin
    t,jnl,sig,s,lock=joined_signer
    name,source_pin,deliveries=_real_original_delivery(t,lock,True)
    receipt=json.loads((lock.parent/name).read_bytes())
    evidence=j.original(json.loads(t.ledger.read_bytes()))
    pin=dict(schema=original_pin.SCHEMA,original_evidence_sha256=j.digest(evidence),
             request_id=t.req["request_id"],delivery_id=t.delivery["delivery_id"],
             receipt_id=receipt["receipt_id"],receipt_sha256=source_pin.read_text())
    owner_pin=t.path/original_pin.NAME
    owner_pin.write_bytes(ipc._canonical(pin));owner_pin.chmod(0o600)
    # Separate original-channel test exercises actual protected pin publication.
    # This role test substitutes supervisor facts, not application/signer code.
    runtime=t.path.parent/"selected-runtime"
    runtime.mkdir(mode=0o700)
    exe=runtime/"interpreter";exe.write_bytes(b"disposable selected interpreter identity")
    module=runtime/"archive_ack_recovery_role.py";module.write_bytes(Path(role.__file__).read_bytes())
    monkeypatch.setattr(role,"__file__",str(module))
    process=dict(pid=os.getpid(),starttime="1",boot_id="fixture",invocation_id="fixture",
                 cgroup="fixture",uid=0,gid=0,groups=[],executable=str(exe),
                 executable_sha256=role._file_sha(str(exe)),cmdline_sha256="c"*64,
                 mount_ns="mnt:[2]",network_ns="net:[2]",
                 interfaces=["lo"],capabilities={},no_new_privs="1",
                 seccomp="2",core_limit=[0,0],isolated=True)
    monkeypatch.setattr(role,"_process",lambda:copy.deepcopy(process))
    # pytest retains capture and runner fds; supervisor fd allowlist is a
    # separate native gate. Only substitute enumeration in this source test.
    real_listdir=os.listdir
    monkeypatch.setattr(os,"listdir",lambda p: ["0","1","2"] if p=="/proc/self/fd" else real_listdir(p))
    monkeypatch.setattr(role,"_used_pid",None)
    grant=dict(schema=role.SCHEMA,entrypoint=role.ENTRYPOINT,process=copy.deepcopy(process),
               namespaces=dict(host_mnt="mnt:[1]",host_net="net:[1]",
                               selected_mnt=process["mount_ns"],selected_net=process["network_ns"]),
               runtime={str(exe):role._file_sha(str(exe)),str(module):role._file_sha(str(module))},
               unit_sha256="a"*64,owner_pin_sha256=j.digest(jnl.pin),
               state_pin_sha256=j.digest(jnl.state_custody.pin),signer_pin_sha256=j.digest(sig.pin),
               public_key_sha256=hashlib.sha256(jnl.key).hexdigest(),
               original_delivery_sha256=j.digest(t.signed_delivery),original_request_sha256=j.digest(t.req),
               policy_sha256=j.digest(t.opts["policy"]),
               authority_sha256=j.digest(t.opts["authority"]["signed_authorization"]),
               original_receipt_pin_sha256=j.digest(pin),receipt_sha256=pin["receipt_sha256"],
               expires_at=int(time.time())+120)
    if defect=="process":process["pid"]+=1
    if defect=="runtime":module.write_bytes(b"foreign runtime")
    if defect=="public-key":grant["public_key_sha256"]="0"*64
    if defect=="signer-pin":grant["signer_pin_sha256"]="0"*64
    if defect=="state-pin":grant["state_pin_sha256"]="0"*64
    if defect=="receipt-pin":grant["original_receipt_pin_sha256"]="0"*64
    if defect=="lock-inode":
        lock.rename(lock.with_name("retained-lock"));lock.touch(mode=0o600);os.chown(lock,993,993)
    if defect=="backing":
        def denied():j.need(False,"selected backing differs")
        monkeypatch.setattr(jnl.state_custody,"backing",denied)
    opts=dict(jnl=jnl,signer=sig,policy=t.opts["policy"],authority=t.opts["authority"],
              request=t.req,signed_delivery=t.signed_delivery)
    if defect:
        with pytest.raises((owner.ReceiverHold,ValueError,OSError)):
            role.run_selected(grant,j.digest(grant),**opts)
        t.unchanged()
        assert sig.inspect()["high_water"]==0
    else:
        result=role.run_selected(grant,j.digest(grant),**opts)
        assert result["receipt_id"]==receipt["receipt_id"] and result["redelivery_authorized"] is False
        assert result["sequence"]==1
        _assert_recovery_counts(jnl,sig,deliveries,t.delivery["delivery_id"],1)
        assert json.loads(t.ledger.read_bytes())["phase"]=="installed"
        with pytest.raises(owner.ReceiverHold,match="already consumed"):
            role.run_selected(grant,j.digest(grant),**opts)
        _assert_recovery_counts(jnl,sig,deliveries,t.delivery["delivery_id"],1)


@pytest.mark.parametrize("after",[False,True])
def test_real_archive_publication_original_socket_pin(after):
    """Real nonroot app and one SCM_RIGHTS delivery; successor uses real sender."""
    import array
    import fcntl
    import socket
    import tempfile
    from pathlib import Path
    from zog.host_install import archive_original_receipt_pin as pins
    provider,adapter=_real_archive_modules()
    real_callback=os.environ.get("ZOG_REAL_ARCHIVE_CALLBACK")=="1"
    if os.geteuid()!=0:pytest.skip("root-owned disposable source fixture")
    with tempfile.TemporaryDirectory(dir="/var/lib",prefix="zog-original-channel-") as base:
        state=Path(base);state.chmod(0o711)
        app_root=state/"app";app_root.mkdir(mode=0o700);os.chown(app_root,993,993)
        app=app_root/"provider-credentials";app.mkdir(mode=0o700);os.chown(app,993,993)
        listener=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        address=str(state/"original.sock");listener.bind(address);os.chmod(address,0o666)
        listener.listen(1);listener.settimeout(5)
        info_r,info_w=os.pipe()
        count_r,count_w=os.pipe()
        sender_pid=os.getpid()
        pid=os.fork()
        if pid==0:
            os.close(info_w);os.close(count_r);listener.close()
            try:
                _drop_app_identity()
                with os.fdopen(info_r,"rb") as source:info=json.load(source)
                scope=info["scope"]
                provider.configuration=lambda:{"root":str(app_root),"collections":scope["collections"]}
                provider.lease=lambda:{"host_id":scope["host_id"],"desired":{
                    "selected":True,"revision":scope["role_revision"]}}
                with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as peer:
                    peer.connect(address);peer.settimeout(5)
                    if real_callback:
                        actual_writer=provider.install_verified_fd
                        def counted_writer(*a,**k):
                            os.write(count_w,b"D")
                            return actual_writer(*a,**k)
                        provider.install_verified_fd=counted_writer
                        if not after:
                            provider._publish_original_receipt=lambda *a,**k:os._exit(73)
                        else:
                            # Interrupt the real writer after the real adapter
                            # frame, before retiring the original pending marker.
                            unlink=provider.os.unlink
                            pending=ac.provider_scope(scope)["scope_id"]+".pending.json"
                            def stop_after_frame(name,*a,**k):
                                if name==pending:os._exit(73)
                                return unlink(name,*a,**k)
                            provider.os.unlink=stop_after_frame
                        adapter.receive_verified_fd(peer,policy=info["policy"],
                            selected_sender=info["sender"],scope=scope,authorization=info["auth"],
                            request=info["request"],delivery_metadata=info["metadata"],
                            handoff_state=info["handoff"],enabled=True,now=info["now"])
                        os._exit(75)
                    data,anc,flags,_=peer.recvmsg(4096,socket.CMSG_SPACE(4),socket.MSG_CMSG_CLOEXEC)
                    assert not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC)
                    assert json.loads(data)==info["transfer"] and len(anc)==1
                    ints=array.array("i");ints.frombytes(anc[0][2]);assert len(ints)==1
                    fd=ints[0]
                    publish=provider._publish_original_receipt
                    def interrupted(*a,**k):
                        if not after:os._exit(73)
                        name,receipt=publish(*a,**k)
                        raw=ipc._canonical({"schema":pins.FRAME_SCHEMA,"receipt":receipt})
                        assert peer.send(raw)==len(raw)
                        os._exit(73)
                    provider._publish_original_receipt=interrupted
                    os.write(count_w,b"D")
                    try:provider.install_verified_fd(scope,info["auth"],info["request"],info["metadata"],fd,
                                                     now=info["now"],enabled=True)
                    finally:os.close(fd)
            except BaseException:
                import traceback;traceback.print_exc();os._exit(74)
            os._exit(75)
        os.close(info_r);os.close(count_w)
        try:
            t=make_target(state,app_pid=pid,begin_handoff=False)
            evidence=json.loads(t.ledger.read_bytes())["original_ack_evidence"][t.req["request_id"]]
            meta={k:v for k,v in t.delivery.items() if k not in ("secret","secret_format")}
            meta["schema"]=adapter.METADATA_SCHEMA
            with os.fdopen(info_w,"wb") as out:
                out.write(ipc._canonical(dict(scope=t.opts["authority"]["scope"],auth=t.auth,
                    request=t.req,metadata=meta,transfer=evidence["transfer"],now=t.opts["authority"]["now"],
                    policy=t.opts["policy"],sender=dict(pid=sender_pid,uid=os.geteuid(),gid=os.getegid()),
                    handoff=dict(status="installing",request_id=t.req["request_id"],delivery_id=t.delivery["delivery_id"],revoked=False))))
            conn,_=listener.accept()
            with conn:
                conn.settimeout(5)
                channel=pins.OriginalPublicationChannel(t.r,conn,policy=t.opts["policy"],
                    transfer=evidence["transfer"],request=t.req,signed_delivery=t.signed_delivery)
                fd=os.memfd_create("original-channel-fixture",os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
                try:
                    os.write(fd,cd.secret_bytes(t.delivery))
                    fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_SHRINK|
                               fcntl.F_SEAL_GROW|fcntl.F_SEAL_SEAL)
                    channel.dispatch_once(fd)
                    with pytest.raises(owner.ReceiverHold):channel.dispatch_once(fd)
                    with pytest.raises(owner.ReceiverHold,match="fresh undisbursed delivery"):
                        pins.OriginalPublicationChannel(t.r,conn,policy=t.opts["policy"],
                            transfer=evidence["transfer"],request=t.req,signed_delivery=t.signed_delivery)
                    if after:
                        pin=channel.retain(now=t.opts["authority"]["now"])
                        scope=ac.provider_scope(t.opts["authority"]["scope"])
                        receipt=app/provider.original_receipt_name(scope,t.delivery["delivery_id"])
                        assert hashlib.sha256(receipt.read_bytes()).hexdigest()==pin["receipt_sha256"]
                        assert json.loads((t.path/pins.NAME).read_bytes())==pin
                        directory,lock,marker=t.r._open()
                        try:assert pins.verify_retained(directory,evidence,j.digest(pin),pin["receipt_sha256"])==pin
                        finally:t.r._close(directory,lock,marker)
                    else:
                        with pytest.raises((owner.ReceiverHold,OSError,ValueError)):
                            channel.retain(now=t.opts["authority"]["now"])
                        assert not (t.path/pins.NAME).exists()
                    with pytest.raises(owner.ReceiverHold):channel.retain(now=t.opts["authority"]["now"])
                finally:os.close(fd)
            _,status=os.waitpid(pid,0);pid=None
            assert os.waitstatus_to_exitcode(status)==73
            assert j.original(json.loads(t.ledger.read_bytes()))==evidence
            assert t.r.inspect_handoff()["status"]=="installing"
            assert os.read(count_r,16)==b"D"
            assert os.read(count_r,1)==b""
            deliveries=[t.delivery["delivery_id"]]
            # Join the actual signer and real recovery callback to the same
            # original socket delivery. No synthetic receipt pin in this path.
            from zog.host_install import archive_state_lock_custody as c
            from zog.host_install import archive_terminal_recovery as terminal
            lock=app/provider.ORIGINAL_APP_LOCK
            paths={str(p) for leaf in (t.path,lock) for p in (leaf,*leaf.parents)}
            state_pin=dict(schema=1,state=str(state),backend="root-directory",owner=str(t.path),
                           app_lock=str(lock),app_uid=993,app_gid=993,
                           identities={p:c.identity(os.lstat(p)) for p in paths})
            custody=c.StateLockCustody(state_pin,j.digest(state_pin),verify_backing=lambda:None)
            t,jnl,sig,_,lock=_join_signer(t,custody,lock)
            scope=ac.provider_scope(t.opts["authority"]["scope"])
            pending=app/provider._names(scope)[2]
            name=provider.original_receipt_name(scope,t.delivery["delivery_id"])
            receipt=app/name
            original_pending=(pending.stat().st_ino,pending.read_bytes())
            _assert_recovery_counts(jnl,sig,deliveries,t.delivery["delivery_id"],0)
            from unittest.mock import patch
            def forbidden(*a,**k):
                deliveries.append("unexpected-redelivery")
                pytest.fail("second credential delivery attempted")
            with patch.object(os,"memfd_create",forbidden),patch.object(provider,"install_verified_fd",forbidden),patch.object(ipc,"send_synthetic_fd_once",forbidden):
                if after:
                    args=_real_recovery_args(t,sig,name,pin["receipt_sha256"])
                    args["_owner_pin_sha256"]=j.digest(pin)
                    first=terminal._recover_original(jnl,**args)
                    assert first["sequence"]==1 and first["receipt_id"]==pin["receipt_id"]
                    nonces=_assert_recovery_counts(jnl,sig,deliveries,t.delivery["delivery_id"],1)
                    retained=t.ledger.read_bytes()
                    second=terminal._recover_original(jnl,**args)
                    assert second["sequence"]==2 and second["receipt_id"]==first["receipt_id"]
                    assert _assert_recovery_counts(jnl,sig,deliveries,t.delivery["delivery_id"],2)[:1]==nonces
                    assert t.ledger.read_bytes()==retained and not pending.exists()
                else:
                    args=_real_recovery_args(t,sig,name,"0"*64)
                    with pytest.raises(owner.ReceiverHold,match="original receipt not published"):
                        terminal._recover_original(jnl,**args)
                    assert not receipt.exists() and (pending.stat().st_ino,pending.read_bytes())==original_pending
                    _assert_recovery_counts(jnl,sig,deliveries,t.delivery["delivery_id"],0)
        finally:
            os.close(count_r)
            listener.close()
            if pid is not None:
                import signal
                os.kill(pid,signal.SIGKILL);os.waitpid(pid,0)
