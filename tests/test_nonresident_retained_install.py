"""Local STATE allocation with actual disposable filesystem and legacy key."""
import copy
import json
import os
from pathlib import Path
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from zog.host_identify import signatures
from zog.host_install import nonresident_retained_install as install
from zog.host_install import retained_managed_identity as r
from zog.host_install import retained_migration_executor as e
from zog.host_install.state_contract import canonical,digest,StateError
from zog.host_install.state_inspect import directory
from zog.host_install.non_resident import build_plan
from test_retained_managed_identity import make_identity
from test_state_directory_runtime import BASE

@pytest.fixture(params=[False,True],ids=["standalone","selected-registry"])
def selection(request):
    old=Ed25519PrivateKey.generate()
    base={"schema":1,"kind":install.KIND,"host_id":str(uuid.uuid4()),
          "fingerprint":signatures.fingerprint(old.public_key()),
          "source_uid":991,"source_gid":991,
          "root_partuuid":str(uuid.uuid4()),"root_filesystem_uuid":str(uuid.uuid4()),
          "root_filesystem_type":"xfs","root_retention_verified":True,
          "registries":[],"control_authority":None}
    if request.param:
        base.update(registries=copy.deepcopy(BASE["bootstrap"]["registries"]),
                    control_authority=copy.deepcopy(BASE["bootstrap"]["control_authority"]))
    return base,old

def test_local_bundle_needs_no_registrar_and_is_compatible_with_reviewed_migration(selection):
    s,key=selection
    b=install._new_bundle(s)
    assert b["marker"]["kind"]=="zog-state-directory"
    assert b["bootstrap"]["mode"]=="existing"
    assert b["installation"]["operation"]=="migration"
    assert b["bootstrap"]["initialization"]["expected_host_uuid"]==s["host_id"]
    assert b["bootstrap"]["initialization"]["expected_fingerprint"]==s["fingerprint"]
    assert build_plan(b)["systemd"]["mount_unit"] is None
    if s["registries"]:
        # Test-only station expectation, supplied later. Local allocation
        # does not need it, and may never fabricate station signer authority.
        pin={"schema":1,"kind":"zog-managed-station-binding","host_id":s["host_id"],
             "fingerprint":s["fingerprint"],"installation_id":b["installation"]["installation_id"],
             "state_volume_id":b["marker"]["state_volume_id"],
             "authority_id":s["control_authority"]["authority_id"],
             "registry_id":s["registries"][0]["registry_id"],"origin":s["registries"][0]["origin"],
             "station_key_id":"a"*64}
        assert r._binding(b,pin)["bundle_sha256"]==digest(b)

@pytest.fixture
def target(tmp_path,selection):
    if os.geteuid()!=0:
        pytest.skip("actual root-owned disposable layout and non-root legacy key proof")
    s,key=selection
    root=tmp_path/"root";root.mkdir(mode=0o755)
    config=root/"config";config.mkdir(mode=0o755)
    sel=root/"selection";sel.mkdir(mode=0o700)
    src=root/"legacy";src.mkdir(mode=0o700)
    pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption())
    binding={"host_id":s["host_id"],"fingerprint":s["fingerprint"]}
    make_identity(src/"identity",991,991,pem,binding)
    fds=[directory(str(p)) for p in (root,config,sel,src/"identity")]
    guards={"fence":True,"backing":True}
    def backing(bundle):
        install.check(guards["backing"],"fixture root backing")
        assert bundle["marker"]["filesystem_uuid"]==s["root_filesystem_uuid"]
    def fenced():
        install.check(guards["fence"],"fixture writer fence")
    def prove(selected):
        fd=fds[-1]
        wanted=identity_witness=r.observe_identity(fd,991,991,selected["host_id"],selected["fingerprint"])
        got=e._worker(991,991,(fd,),lambda:r._load_service_key(
            fd,selected["host_id"],selected["fingerprint"])[1])
        assert got==wanted
        return got
    def apply(selected=None,**kw):
        return install.execute(*fds[:3],selected if selected is not None else s,
            verify_backing=backing,verify_fenced=fenced,verify_identity=prove,**kw)
    try:
        yield dict(s=s,root=root,config=config,sel=sel,src=src,pem=pem,
                   guards=guards,apply=apply,fd=fds[-1],prove=prove)
    finally:
        for fd in fds: os.close(fd)

def test_real_directory_transaction_retries_without_reallocation(target):
    t=target
    result=t["apply"]()
    intent=t["sel"]/install.INTENT
    raw=intent.read_bytes(); inode=intent.stat().st_ino
    saved=json.loads(raw)
    b=saved["bundle"]
    assert result["bundle_sha256"]==digest(b)
    assert result["identity_migrated"] is False and result["control_authorized"] is False
    state=t["root"]/"state"
    assert (state/".zog-state.json").read_bytes()==canonical(b["marker"])
    assert (state/".zog-prepared.json").exists()
    assert not (state/"host-discover/identity").exists()
    for n in install.NAMES:
        assert (t["config"]/n).read_bytes()==canonical(b[n.removesuffix(".json")])
    assert t["apply"]()==result
    assert intent.read_bytes()==raw and intent.stat().st_ino==inode
    assert (t["src"]/"identity/identity.pem").read_bytes()==t["pem"]

@pytest.mark.parametrize("point",["before-intent-publication","intent-durable",
    "staged:.zog-state.json","linked:.zog-state.json","published:.zog-prepared.json",
    "staged:installation.json","linked:bootstrap.json","published:bootstrap.json"])
def test_abrupt_exit_and_supported_retry(target,point):
    t=target
    pid=os.fork()
    if pid==0:
        try:
            t["apply"](checkpoint=lambda p:os._exit(73) if p==point else None)
        except BaseException:
            os._exit(74)
        os._exit(75)
    _,status=os.waitpid(pid,0)
    assert os.waitstatus_to_exitcode(status)==73
    intent=t["sel"]/install.INTENT
    before=intent.read_bytes() if intent.exists() else None
    if point=="before-intent-publication":
        assert before is None and not (t["root"]/"state").exists()
        assert not list(t["config"].iterdir())
    else:
        assert before is not None
    result=t["apply"]()
    assert result["identity_created"] is False
    if before is not None: assert intent.read_bytes()==before
    assert t["apply"]()==result
    assert (t["src"]/"identity/identity.pem").read_bytes()==t["pem"]

@pytest.mark.parametrize("case",["unmarked-data","foreign-marker","linked-state",
                                  "existing-config","wrong-key","unfenced","wrong-backing"])
def test_unknown_evidence_refused_before_allocation(target,case):
    t=target; state=t["root"]/"state"
    s=copy.deepcopy(t["s"])
    if case in ("unmarked-data","foreign-marker"):
        state.mkdir(mode=0o755)
        p=state/("unknown" if case=="unmarked-data" else ".zog-state.json")
        p.write_bytes(b"retain");p.chmod(0o444)
    elif case=="linked-state": state.symlink_to(t["src"])
    elif case=="existing-config":
        p=t["config"]/"bootstrap.json";p.write_bytes(b"retain");p.chmod(0o444)
    elif case=="wrong-key": s["fingerprint"]="0"*64
    elif case=="unfenced": t["guards"]["fence"]=False
    elif case=="wrong-backing":t["guards"]["backing"]=False
    with pytest.raises((StateError,OSError)):t["apply"](s)
    assert not (t["sel"]/install.INTENT).exists()
    assert (t["src"]/"identity/identity.pem").read_bytes()==t["pem"]
    if case in ("unmarked-data","foreign-marker","existing-config"):
        assert p.read_bytes()==b"retain"

def test_completed_state_configuration_or_selection_drift_holds(target):
    t=target
    t["apply"]()
    raw=(t["sel"]/install.INTENT).read_bytes()
    s=copy.deepcopy(t["s"])
    s["root_filesystem_type"]="ext4"
    with pytest.raises(StateError):t["apply"](s)
    b=t["config"]/"bootstrap.json"
    b.write_bytes(b"foreign")
    with pytest.raises(StateError):t["apply"]()
    assert b.read_bytes()==b"foreign"
    assert (t["sel"]/install.INTENT).read_bytes()==raw


def test_exact_allocated_bundle_feeds_reviewed_migration_without_reissuing_ids(target):
    t=target
    if not t["s"]["registries"]:
        pytest.skip("managed migration requires separately selected registry configuration")
    from test_retained_managed_identity import Context, record
    result=t["apply"]()
    saved=json.loads((t["sel"]/install.INTENT).read_bytes())
    b=saved["bundle"]
    pin={"schema":1,"kind":"zog-managed-station-binding","host_id":t["s"]["host_id"],
         "fingerprint":t["s"]["fingerprint"],"installation_id":result["installation_id"],
         "state_volume_id":result["state_volume_id"],
         "authority_id":t["s"]["control_authority"]["authority_id"],
         "registry_id":t["s"]["registries"][0]["registry_id"],
         "origin":t["s"]["registries"][0]["origin"],"station_key_id":"a"*64}
    key=serialization.load_pem_private_key(t["pem"],password=None)
    plan={"schema":1,"kind":r.PLAN,"migration_id":str(uuid.uuid4()),
          "binding":r._binding(b,pin),"source":saved["source_witness"],"move":"rename",
          "public_key":signatures.public_text(key.public_key())}
    ctx=Context(t["root"]/"state",b)
    custody=t["root"]/"migration-custody";custody.mkdir(mode=0o700)
    fds=[directory(str(t["src"])),directory(str(custody)),
         record(custody,"plan.json",plan),record(custody,"station.json",pin,0o444)]
    config_before={n:(t["config"]/n).read_bytes() for n in install.NAMES}
    def installed():
        assert all((t["config"]/n).read_bytes()==v for n,v in config_before.items())
        install.prepared_layout(ctx)
    def fenced():assert t["guards"]["fence"]
    def apply(**kw):
        return e.execute(ctx,*fds,approved_plan_sha256=digest(plan),
                         verify_fenced=fenced,verify_installation=installed,**kw)
    try:
        # Precommit interruption and supported rollback keep the local
        # installation/STATE allocation, restore the original key path.
        class Stop(BaseException):pass
        def interrupt(p):
            if p=="original-renamed":raise Stop()
        with pytest.raises(Stop):apply(checkpoint=interrupt)
        assert apply(rollback=True)["status"]=="rolled-back"
        restored=t["src"]/"identity"
        assert [restored.stat().st_dev,restored.stat().st_ino]==saved["source_witness"]["identity_inode"]
        assert (restored/"identity.pem").read_bytes()==t["pem"]
        assert t["apply"]()==result
        installed()
    finally:
        for fd in [*fds,ctx.fd]:os.close(fd)
