"""Protected collector source tests. Kernel files/custody real, selected
manager/storage/identity observations mocked explicitly in orchestration cases.
No assertion of native acceptance. Actual aggregate wheel tested separately.
"""
import json
import os
from pathlib import Path
import shutil
import tempfile
from unittest.mock import patch
import pytest

from zog.host_install import compiler_installation_evidence as e


@pytest.fixture
def root():
    if os.geteuid()!=0:
        pytest.skip("actual root-owned evidence fixture required")
    d=Path(tempfile.mkdtemp(prefix="zog-evidence-",dir="/var/lib"))
    d.chmod(0o755)
    try:yield d
    finally:shutil.rmtree(d)


def put(p,value):
    p.write_bytes(e.canonical(value))
    p.chmod(0o400)
    return dict(path=str(p),sha256=e.sha(p.read_bytes()))


def setup(root):
    owner=dict(project_path=str(root/"project"),project_owner=[1001,1001],
               state_path=str(root/"project/state"),state_backing=dict(
               backend="root-directory",filesystem_uuid="fs",partition_uuid="part",
               device_identity="device",mount_path="/",mount_root="/"),
               controller_peer=[1001,1001])
    selection=dict(schema=1,kind=e.SELECTION,host_id="fixture-host",installation_id="fixture-install",
                   project_id="fixture-project",owner_selection=owner,epoch="a"*32,
                   current_installation=str(root/"current-installation.json"))
    ref=put(root/"selection.json",selection)
    put(root/"current-installation.json",dict(schema=1,kind="zog-compiler-current-installation-v1",phase="current",
        host_id=selection["host_id"],installation_id=selection["installation_id"],project_id=selection["project_id"],
        boot_id=e.boot(),epoch=selection["epoch"],selection_sha256=ref["sha256"]))
    actual=root/"runtime";actual.mkdir()
    (actual/"executable").write_bytes(b"selected executable")
    (actual/"service").write_bytes(b"selected service")
    backing=root/"backing";backing.mkdir()
    record=dict(path="/etc/zog/host-install/installation.json",sha256="1"*64,record_id="record",
                host_identity_reference="/run/host-install/identity-consumed.json",
                host_public_fingerprint="2"*64,state_identity_reference="/etc/state-reference.json")

    def observed(s,digest):
        assert s==selection
        b=e.boot()
        measured=e.inventory([actual])
        backs={key:e.backing(backing)[0] for key in ("project","state")}
        reports={role:{"fixture":True} for role in e.ROLES}
        reports["runtime"]={"inventory":measured}
        reports["services"]={"process":{"runtime":"inactive-not-observed"}}
        reports["storage"]={"backing":backs}
        reports["fence"]={"current_installation":e.current_installation(s,digest)}
        return b,record,backs,reports

    return ref,selection,actual,backing,observed


def test_collect_verify_and_stale_runtime(root):
    ref,s,actual,backing,observed=setup(root)
    with patch.object(e,"observe",observed):
        d=e.collect(ref,root/"published")
        summary=json.loads(Path(d["evidence_path"]).read_bytes())
        assert set(summary["reports"])==set(e.ROLES)
        assert summary["execution_authorized"] is False
        assert e.verify(ref,d)["authenticated_controller_peer"]=="not-observed"
        assert Path(d["evidence_path"]).stat().st_mode&0o777==0o444
        assert all(Path(v["path"]).stat().st_mode&0o777==0o400 for v in summary["reports"].values())
        with pytest.raises(e.Hold,match="already exists"):e.collect(ref,root/"published")
        (actual/"executable").write_bytes(b"replaced")
        with pytest.raises(e.Hold,match="stale installed"):e.verify(ref,d)
        (actual/"executable").write_bytes(b"selected executable")
        # Same-byte new inode is stale too.
        (actual/"service").rename(actual/"old")
        (actual/"service").write_bytes(b"selected service")
        (actual/"old").unlink()
        with pytest.raises(e.Hold,match="stale installed"):e.verify(ref,d)


def test_backing_and_boot_replacement(root):
    ref,s,actual,backing,observed=setup(root)
    with patch.object(e,"observe",observed):
        d=e.collect(ref,root/"published")
        backing.rename(root/"old-backing");backing.mkdir()
        with pytest.raises(e.Hold,match="stale installed"):e.verify(ref,d)
        with patch.object(e,"boot",return_value="other-boot"):
            with pytest.raises(e.Hold,match="stale or foreign"):e.verify(ref,d)


def test_report_tamper_missing_and_selection_change(root):
    ref,s,actual,backing,observed=setup(root)
    with patch.object(e,"observe",observed):
        d=e.collect(ref,root/"published")
        report=root/"published/runtime.json"
        before=report.read_bytes()
        report.write_bytes(before+b" ")
        with pytest.raises(e.Hold,match="digest"):e.verify(ref,d)
        report.write_bytes(before);report.unlink()
        with pytest.raises(OSError):e.verify(ref,d)
        bad=dict(s);bad["installation_id"]="replacement"
        different=put(root/"replacement.json",bad)
        with pytest.raises(e.Hold,match="stale or foreign"):e.verify(different,d)


def test_incomplete_readback_never_publishes(root):
    ref,s,actual,backing,observed=setup(root)
    def incomplete(_,digest):
        b,i,backs,r=observed(s,digest)
        del r["journal"]
        return b,i,backs,r
    with patch.object(e,"observe",incomplete):
        with pytest.raises(KeyError):e.collect(ref,root/"published")
        assert not (root/"published").exists()


def test_custody_links_and_mismatch(root):
    a=put(root/"record.json",{"x":1})
    link=root/"link.json";link.symlink_to(root/"record.json")
    with pytest.raises(e.Hold):e.bound(dict(path=str(link),sha256=a["sha256"]))
    os.link(root/"record.json",root/"hardlink")
    with pytest.raises(e.Hold):e.bound(a)
    (root/"hardlink").unlink()
    (root/"record.json").chmod(0o666)
    with pytest.raises(e.Hold):e.bound(a)
    with pytest.raises(e.Hold):e.decode(b'{"x":1,"x":2}')


def test_explicit_identity_incompatibilities(root):
    owner=dict(project_path=str(root/"project"),state_path=str(root/"project/state"),
               project_owner=[1001,1001],controller_peer=[1002,1002])
    with patch.object(e,"account",return_value={"home":str(root)}):
        with pytest.raises(e.Hold,match="peer differs"):e.accounts(owner)
        owner["controller_peer"]=[1001,1001]
        with patch.object(e,"account",return_value={"home":"/home/other"}):
            with pytest.raises(e.Hold,match="outside selected account home"):e.accounts(owner)
        (root/"project/state").mkdir(parents=True)
        (root/"project/package").mkdir()
        with pytest.raises(e.Hold,match="Project owner differs"):e.accounts(owner)
    with pytest.raises(e.Hold,match="nonroot"):e.pair([0,0])
    with pytest.raises(e.Hold,match="nonroot"):e.pair([1001,0])


def test_expected_inventory_compares_actual_file_bytes(root):
    d=root/"runtime";d.mkdir()
    p=d/"launcher";p.write_bytes(b"original")
    initial=e.inventory([d])
    expected={name:{k:row[k] for k in ("sha256","size","mode")} for name,row in initial.items()}
    e.compare_inventory(initial,expected)
    p.write_bytes(b"modified")
    with pytest.raises(e.Hold,match="installed bytes"):e.compare_inventory(e.inventory([d]),expected)
    p.write_bytes(b"original")
    (d/"extra").touch()
    with pytest.raises(e.Hold,match="incomplete or extra"):e.compare_inventory(e.inventory([d]),expected)


def test_current_selection_withdrawal_and_same_byte_replacement(root):
    ref,s,actual,backing,observed=setup(root)
    with patch.object(e,"observe",observed):
        d=e.collect(ref,root/"published")
        current=root/"current-installation.json"
        original=current.read_bytes()
        current.rename(root/"withdrawn.json")
        with pytest.raises(OSError):e.verify(ref,d)
        # Restored bytes on a different inode are not the same selected epoch.
        current.write_bytes(original);current.chmod(0o400)
        with pytest.raises(e.Hold,match="stale installed"):e.verify(ref,d)


def test_exact_owner_device_mapping():
    assert e.device_matches("vol-0123","vol0123","Amazon Elastic Block Store")
    assert not e.device_matches("vol-0123","vol0123","other")
    assert not e.device_matches("vol-0123","vol4567","Amazon Elastic Block Store")
    assert e.device_matches("local-serial","local-serial","other")


def test_direct_verifier_response_requires_actual_enabled_observations():
    # Unit test of response projection, not a successful native attestation.
    observed={"runtime":{"capability":"client-capable"},
              "services":{"process":{"runtime":"active-manager-observed"},
                  "shared_mode":"enabled","authenticated_controller_peer":"transport-only",
                  "live_shared":{"mode":"enabled-dispatch-observed","grant_authorized":False}},
              "journal":{"broker":{"status":"active-manager-observed"},"peer_pidfd_supported":True}}
    assert e.current_response(observed)==dict(status="current-installation-observation",
        service="active-manager-observed",authenticated_controller_peer="transport-only",
        execution_authorized=False,grant_authorized=False,native_compiler_accepted=False)
    import copy
    for role,key,bad in (("runtime","capability","off"),("services","shared_mode","recovery"),
        ("services","authenticated_controller_peer","not-observed"),("services","live_shared",None),
        ("journal","broker",{"status":"not-running"}),("journal","peer_pidfd_supported",False)):
        wrong=copy.deepcopy(observed);wrong[role][key]=bad
        with pytest.raises(e.Hold,match="native enabled"):e.current_response(wrong)
    observed["services"]={"process":{"runtime":"inactive-not-observed"}}
    assert e.current_response(observed)["service"]=="inactive-not-observed"
    assert e.current_response(observed)["authenticated_controller_peer"]=="not-observed"


def test_reconciled_profile_refuses_old_producer_or_publisher():
    assert e.compatible(e.COMPATIBLE)
    for k in ("image-build","host-deploy"):
        other=dict(e.COMPATIBLE);other[k]="0"*40
        assert not e.compatible(other)


def test_physical_state_source_does_not_choose_or_expose_protected_root():
    assert e.host_state_source("/explicit-fixture")==Path("/state/explicit-fixture")
    for bad in ("/","/host-discover","/box-control","/nested/subdir","/../x","/.zog-state.json","relative"):
        with pytest.raises(e.Hold,match="select a separate"):e.host_state_source(bad)


def test_physical_state_mapping_requires_same_selected_inode(monkeypatch):
    # Pure validation against synthetic mount observations; real destination
    # filesystem identity must still be read from the native kernel.
    from types import SimpleNamespace
    owner=dict(state_path="/home/fixture/project/state",project_owner=[1001,1001],
        state_backing=dict(backend="dedicated-filesystem",mount_path="/home/fixture/project/state",mount_root="/explicit-fixture"))
    base=dict(major_minor="8:1",source="/dev/example",fstype="ext4",boot_id="boot")
    physical=dict(base,path="/state",inode=[1,10],mount_id=100,root="/")
    source=dict(base,path="/state/explicit-fixture",inode=[1,11],mount_id=100,root="/")
    logical=dict(base,path=owner["state_path"],inode=[1,11],mount_id=101,root="/explicit-fixture")
    physrow=["100","1","8:1","/","/state","rw","-","ext4","/dev/example","rw"]
    logicalrow=["101","1","8:1","/explicit-fixture",owner["state_path"],"rw","-","ext4","/dev/example","rw"]
    monkeypatch.setattr(e,"backing",lambda p:(physical,physrow) if str(p)=="/state" else (source,physrow))
    monkeypatch.setattr(Path,"lstat",lambda p:SimpleNamespace(st_uid=1001,st_gid=1001,st_mode=0o40700))
    assert e.check_host_state_alias(owner,logical,logicalrow)["source"]==source
    for change in (dict(inode=[1,12]),dict(mount_id=100),dict(major_minor="8:2"),dict(boot_id="old")):
        with pytest.raises(e.Hold,match="exact selected physical"):e.check_host_state_alias(owner,dict(logical,**change),logicalrow)
