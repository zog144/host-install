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

REAL_MANAGER = e.manager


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
    # The previously accepted aggregate is retained for rollback, not a
    # current client-capable selection under the successor compatibility pin.
    assert not e.compatible(dict(e.COMPATIBLE, **{"image-build": "3d30d77b9a66c8efbbda546dd686edec6a7975f0"}))
    assert not e.compatible(dict(e.COMPATIBLE, **{"root-control": "ad34e00f65abc2cfe43a280a673739e314d620e4"}))
    assert not e.compatible(dict(e.COMPATIBLE, **{"root-control": "3e35218ea96bf55d0786d3b68546367ff95e7d3c"}))
    for k in ("image-build","host-deploy","root-control"):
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


@pytest.mark.parametrize("layout", ["root-directory", "dedicated-filesystem", "physical-bind"])
@pytest.mark.parametrize("local_only", [False, True])
def test_compatible_runtime_selected_storage_layout(root, monkeypatch, layout, local_only):
    """Real protected collect/verify and directory inodes; synthetic block/mount
    observations and unrelated service/runtime/identity probes. No native PASS."""
    import stat
    import time
    from types import SimpleNamespace

    project = root / "project"
    state = project / "state"
    package = project / "package"
    project.mkdir()
    state.mkdir()
    package.mkdir()
    ids = [1001, 1001]
    for p in (project, state, package):
        os.chown(p, *ids)
    device = root / "fixture-device"
    device.touch()
    mount_path = "/" if layout == "root-directory" else str(state)
    mount_root = "/explicit-fixture" if layout == "physical-bind" else "/"
    owner = dict(project_path=str(project), state_path=str(state),
                 project_owner=ids, controller_peer=ids,
                 state_backing=dict(
                     backend="root-directory" if layout == "root-directory" else "dedicated-filesystem",
                     filesystem_uuid="fs", partition_uuid="part", device_identity="serial",
                     mount_path=mount_path, mount_root=mount_root))
    # Hardcode the accepted tuple independently of the implementation constant.
    sources = {
        "image-build": "9794fc2cc7a6ff72bb93cba52d9ad95e86302131",
        "host-deploy": "b6091904622756028aaf97e6b784ad279422fb50",
        "box-control": "007bc2ff8b87ee2270b74a1adb7b7ca46e83132c",
        "root-control": "3ba448591cda10a323c7843e46d15eaeaadde8c6",
        "build-record": "c2e7af62c78b0d7f8a9be66f697b169df5da0b72",
    }
    assert e.compatible(sources)
    assert not e.compatible(dict(sources, **{"host-deploy": "2782a64eeee611c5e07e6442c297388dd96bb9a7"}))
    account = dict(uid=ids[0], gid=ids[1], home=str(root), supplementary=[])
    monkeypatch.setattr(e, "account", lambda chosen: account)
    assert e.accounts(owner)["project_owner"] == account

    real_stat, real_lstat, real_read_text = Path.stat, Path.lstat, Path.read_text
    boot_id = e.boot()
    project_row = ["100", "1", "8:1", "/", "/", "rw", "-", "ext4", str(device), "rw"]
    state_row = project_row if layout == "root-directory" else [
        "101", "100", "8:1", mount_root, mount_path, "rw", "-", "ext4", str(device), "rw"]
    physical_row = ["102", "100", "8:1", "/", "/state", "rw", "-", "ext4", str(device), "rw"]
    observed = {"alias_inode": None, "serial": "serial"}
    original_state_inode = state.stat()
    def fake_stat(p, *args, **kwargs):
        if p == device:
            return SimpleNamespace(st_mode=stat.S_IFBLK | 0o600, st_rdev=os.makedev(8, 1))
        return real_stat(p, *args, **kwargs)
    def fake_lstat(p, *args, **kwargs):
        if p == Path("/state/explicit-fixture"):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=ids[0], st_gid=ids[1])
        return real_lstat(p, *args, **kwargs)
    def fake_text(p, *args, **kwargs):
        if p == Path("/proc/self/mountinfo"):
            rows = [project_row]
            if layout != "root-directory":
                rows.append(state_row)
            if layout == "physical-bind":
                rows.append(physical_row)
            return "\n".join(" ".join(row) for row in rows)
        return real_read_text(p, *args, **kwargs)
    def backing(p):
        p = Path(p)
        if p == project:
            st, row = real_stat(p), project_row
            inode = [st.st_dev, st.st_ino]
        elif p == state:
            st, row = real_stat(p), state_row
            inode = [st.st_dev, st.st_ino]
        elif layout == "physical-bind" and p == Path("/state"):
            row, inode = physical_row, [original_state_inode.st_dev, 999]
        elif layout == "physical-bind" and p == Path("/state/explicit-fixture"):
            row = physical_row
            inode = observed["alias_inode"] or [original_state_inode.st_dev, original_state_inode.st_ino]
        else:
            raise AssertionError("unexpected physical STATE access: " + str(p))
        return dict(path=str(p), inode=inode, mount_id=int(row[0]), major_minor=row[2],
                    root=row[3], source=row[-2], fstype=row[-3], boot_id=boot_id), row
    monkeypatch.setattr(Path, "stat", fake_stat)
    monkeypatch.setattr(Path, "lstat", fake_lstat)
    monkeypatch.setattr(Path, "read_text", fake_text)
    monkeypatch.setattr(e, "backing", backing)
    monkeypatch.setattr(e, "command", lambda args: json.dumps({"blockdevices": [
        {"uuid": "fs", "partuuid": "part", "maj:min": "8:1", "serial": observed["serial"], "model": "fixture"}]}))

    prov = put(root / "provenance.json", dict(host_id="fixture-host", project_id="fixture-project"))
    ctrl = put(root / "controller.json", dict(project_root=str(project), socket_path="/run/zog/root-control.sock"))
    for ref in (prov, ctrl):
        Path(ref["path"]).chmod(0o444)
    fence = put(root / "fence.json", dict(schema=1, kind="zog-compiler-observation-fence-v1",
        host_id="fixture-host", project_id="fixture-project", boot_id=boot_id,
        expires_at=int(time.time())+600, authority="fixture", writer_exclusion=True))
    selection = dict(schema=1, kind=e.SELECTION, host_id="fixture-host", project_id="fixture-project",
        installation_id="fixture-install", owner_selection=owner, runtime={"sources":sources, "interpreter":"/fixture/python"},
        services={"socket":"/run/zog/root-control.sock"}, journal={}, identity={"host_reference": {"fixture": True}}, fence=fence,
        configs={"provenance":prov,"controller":ctrl}, epoch="a"*32,
        current_installation=str(root/"current-installation.json"))
    if local_only:
        from contextlib import nullcontext
        from zog.host_install import state_inspect
        record=dict(installation_id="fixture-install",record_id="record")
        record_ref=put(root/"installation.json",record)
        association=put(root/"association.json",dict(schema=1,installation_id="fixture-install",state_volume_id="volume",owner_selection=owner))
        canonical_ref=dict(record_ref,path="/etc/zog/host-install/installation.json")
        selection["identity"]=dict(record=canonical_ref,host_reference=None,state_reference=association)
        original_bound=e.bound
        def bound(ref,*args,**kwargs):
            if ref==canonical_ref:
                raw,row=original_bound(record_ref,*args,**kwargs)
                return raw,dict(row,path=canonical_ref["path"])
            return original_bound(ref,*args,**kwargs)
        monkeypatch.setattr(e,"bound",bound)
        monkeypatch.setattr(state_inspect,"inspect_live",lambda:nullcontext(SimpleNamespace(bundle=dict(installation=record,bootstrap=dict(state=dict(state_volume_id="volume"))),recheck=lambda:None)))
    ref = put(root/"selection.json", selection)
    put(root/"current-installation.json", dict(schema=1, kind="zog-compiler-current-installation-v1",
        phase="current", host_id=selection["host_id"], installation_id=selection["installation_id"],
        project_id=selection["project_id"], boot_id=boot_id, epoch=selection["epoch"],
        selection_sha256=ref["sha256"]))
    monkeypatch.setattr(e, "runtime", lambda *args: {"inventory":{}, "capability":"client-capable"})
    monkeypatch.setattr(e, "configured_runner_observation", lambda *args: {"fixture":True})
    monkeypatch.setattr(e, "manager", lambda *args: {"process":{"runtime":"inactive-not-observed"}})
    monkeypatch.setattr(e, "journal", lambda *args: {})
    monkeypatch.setattr(e, "identity", lambda *args: pytest.fail("strict identity invoked") if local_only else ({}, {}))

    # Exercise the real collector -> observe -> manager path before the
    # synthetic successful storage observation. Stop at a deliberately wrong
    # effective digest, after native text parsing and command normalization.
    from zog.host_install import compiler_systemd_command_identity as parser
    from test_systemd_252_empty_array_properties import NATIVE
    parser_path = root/"site/zog/host_install/compiler_systemd_command_identity.py"
    parser_path.parent.mkdir(parents=True)
    shutil.copyfile(parser.__file__, parser_path)
    parser_path.chmod(0o400)
    parser_bytes, parser_row = e.read(parser_path)
    services = dict(unit="zog-root-control.service", files=[], expected_sha256="0"*64,
        parser=dict(path=str(parser_path),sha256=e.sha(parser_bytes)),
        socket="/run/zog/root-control.sock", shared_config={}, expected_state="active",
        process_argv_sha256="0"*64, journal_enabled=True, peer_probe=True)
    native_selection = dict(selection, services=services,
        runtime=dict(selection["runtime"], site=str(root/"site")))
    native_ref = put(root/"native-selection.json", native_selection)
    current_path = root/"current-installation.json"
    current_bytes = current_path.read_bytes()
    current = e.decode(current_bytes)
    current["selection_sha256"] = native_ref["sha256"]
    current_path.chmod(0o600)
    current_path.write_bytes(e.canonical(current))
    current_path.chmod(0o400)
    original_manager = REAL_MANAGER
    with monkeypatch.context() as m:
        m.setattr(e,"manager",original_manager)
        m.setattr(e,"runtime",lambda *args: {"inventory":{str(parser_path):parser_row},"capability":"client-capable"})
        m.setattr(Path,"read_text",lambda p,*a,**kw: "systemd" if p==Path("/proc/1/comm") else fake_text(p,*a,**kw))
        storage_command = e.command
        def native_command(args):
            if args[0]=="/usr/bin/systemctl":
                if "--version" in args: return "systemd 252"
                if "--property=Version" in args: return "252"
                return NATIVE
            return storage_command(args)
        m.setattr(e,"command",native_command)
        with pytest.raises(e.Hold,match="effective service selection differs"):
            e.collect(native_ref,root/"native-refused")
        assert not (root/"native-refused").exists()
        # Exercise the actual manager mapping boundary with real kernel mmap
        # rows and real inventory. Other service observations are fixtures.
        import mmap
        from contextlib import ExitStack
        native = root/"locale-fixture"
        native.mkdir()
        archive = native/"locale-archive"
        with archive.open("wb") as stream:
            stream.truncate(223542144)
        alias = native/"locale-archive.real"
        os.link(archive, alias)
        cache, ctype = native/"gconv-modules.cache", native/"LC_CTYPE"
        for item in (cache, ctype):
            item.write_bytes(b"native fixture")
        interpreter = native/"python"
        interpreter.write_bytes(b"fixture interpreter")
        unit = root/"fixture.service"
        argv = [str(interpreter), "-I", "-B", "-m", "zog.root_control.daemon"]
        unit.write_text("[Service]\nExecStart="+" ".join(argv)+"\n")
        unit_ref = dict(path=str(unit), sha256=e.sha(unit.read_bytes()))
        shared = put(root/"shared.json",dict(schema="zog-shared-startup-v1",mode="recovery"))
        Path(shared["path"]).chmod(0o600)
        shared_ref = dict(shared,path="/etc/zog/shared-execution.json")
        previous_bound = e.bound
        def service_bound(ref,*args,**kwargs):
            if ref == shared_ref:
                body,row = previous_bound(shared,*args,**kwargs)
                return body,dict(row,path=shared_ref["path"])
            return previous_bound(ref,*args,**kwargs)
        m.setattr(e,"bound",service_bound)
        output = NATIVE.replace("/var/lib/zog/compiler-installation/prefixes/pr87-17553165168/runtime/bin/python",str(interpreter)).replace("/etc/systemd/system/zog-root-control.service",str(unit)).replace("ROOT_CONTROL_SOCKET_GID=24201","ROOT_CONTROL_SOCKET_GID=1001")
        keys = tuple(line.partition("=")[0] for line in output.splitlines()) + tuple(sorted(parser.EMPTY_ARRAY_PROPERTIES))
        raw = parser.parse_show_output(output, keys)
        stable_keys = tuple(k for k in keys if k not in ("ActiveState","SubState","MainPID","ControlPID","InvocationID","Job","NeedDaemonReload","ControlGroup"))
        stable,_ = parser.normalize_effective({k:raw[k] for k in stable_keys},stable_keys)
        cmdline = b"\0".join(v.encode() for v in argv)+b"\0"
        services.update(files=[unit_ref],expected_sha256=e.sha(e.canonical(stable)),
                        shared_config=shared_ref,process_argv_sha256=e.sha(cmdline))
        native_selection["runtime"]["interpreter"]=str(interpreter)
        native_ref=put(root/"mapping-selection.json",native_selection)
        current["selection_sha256"]=native_ref["sha256"]
        current_path.chmod(0o600)
        current_path.write_bytes(e.canonical(current))
        current_path.chmod(0o400)
        measured=e.inventory([], [parser_path,interpreter,archive,alias,cache,ctype])
        m.setattr(e,"runtime",lambda *args: {"inventory":measured,"capability":"client-capable"})
        m.setattr(e,"command",lambda args: output if args[0]=="/usr/bin/systemctl" and "--all" in args else native_command(args))
        proc=Path("/proc")/raw["MainPID"]
        original_resolve,original_bytes=Path.resolve,Path.read_bytes
        m.setattr(Path,"resolve",lambda p,*a,**kw: interpreter if p==proc/"exe" else original_resolve(p,*a,**kw))
        m.setattr(Path,"stat",lambda p,*a,**kw: real_stat(interpreter) if p==proc/"exe" else fake_stat(p,*a,**kw))
        m.setattr(Path,"read_bytes",lambda p,*a,**kw: cmdline if p==proc/"cmdline" else b"ROOT_CONTROL_SOCKET=/run/zog/root-control.sock\0ROOT_CONTROL_SOCKET_GID=1001\0ROOT_CONTROL_JOURNAL_BARRIER=1\0" if p==proc/"environ" else original_bytes(p,*a,**kw))
        with ExitStack() as stack:
            for item in (archive,cache,ctype):
                stream=stack.enter_context(item.open("rb"))
                stack.enter_context(mmap.mmap(stream.fileno(),0,access=mmap.ACCESS_READ))
            lines=[line for line in real_read_text(Path("/proc/self/maps")).splitlines()
                   if line.split(None,5)[-1] in {str(archive),str(cache),str(ctype)}]
            assert len(lines)>=3
            def process_text(p,*a,**kw):
                if p==proc/"maps": return "\n".join(lines)
                if p==proc/"status": return "Uid: 0 0 0 0\nGid: 0 0 0 0"
                if p==proc/"cgroup": return "0::"+raw["ControlGroup"]
                if p==proc/"stat": return "(fixture) "+" ".join(["0"]*20)
                if p==Path("/proc/1/comm"): return "systemd"
                return fake_text(p,*a,**kw)
            m.setattr(Path,"read_text",process_text)
            original_readlink=os.readlink
            m.setattr(os,"readlink",lambda p,*a,**kw: "mnt:[fixture]" if Path(p)==proc/"ns/mnt" else original_readlink(p,*a,**kw))
            with pytest.raises(e.Hold,match="controller mount namespace differs"):
                e.collect(native_ref,root/"mapping-refused")
            del measured[str(cache)]
            with pytest.raises(e.Hold,match="unmeasured active file mapping"):
                e.collect(native_ref,root/"mapping-unmeasured")
            assert not (root/"mapping-refused").exists()
            assert not (root/"mapping-unmeasured").exists()
    current_path.chmod(0o600)
    current_path.write_bytes(current_bytes)
    current_path.chmod(0o400)
    desc = e.collect(ref, root/"published")
    if local_only:
        assert json.loads((root/"published/identity.json").read_bytes())["observation"]["scope"]=="local-installation-only"
    storage = json.loads((root/"published/storage.json").read_bytes())["observation"]
    assert ("physical_state_alias" in storage) == (layout == "physical-bind")
    assert storage["backing"]["state"]["mount_id"] == int(state_row[0])
    assert e.verify(ref, desc) == dict(status="current-installation-observation",
        service="inactive-not-observed", authenticated_controller_peer="not-observed",
        execution_authorized=False, grant_authorized=False, native_compiler_accepted=False)
    # Actual selection and observed mount must agree, not just a layout label.
    wrong = dict(owner, state_backing=dict(owner["state_backing"], mount_root="/foreign"))
    with pytest.raises(e.Hold, match="selected mount differs"):
        e.storage(wrong)
    observed["serial"] = "substituted"
    with pytest.raises(e.Hold, match="physical backing differs"):
        e.verify(ref, desc)
    observed["serial"] = "serial"
    if layout == "physical-bind":
        observed["alias_inode"] = [original_state_inode.st_dev, original_state_inode.st_ino+1]
        with pytest.raises(e.Hold, match="exact selected physical"):
            e.verify(ref, desc)
        observed["alias_inode"] = None
    state.rename(project/"old-state")
    state.mkdir()
    os.chown(state, *ids)
    with pytest.raises(e.Hold, match="stale installed|exact selected physical"):
        e.verify(ref, desc)
    print("COMPATIBLE_STORAGE_LAYOUT_PASS", layout)


def test_native_bytecode_closed_hardlinks(root):
    prefix=root/"venv";prefix.mkdir()
    stdlib=root/"python3.12";stdlib.mkdir()
    cache=stdlib/"__pycache__";cache.mkdir()
    a=cache/"m.cpython-312.pyc";a.write_bytes(b"fixture")
    b=cache/"m.cpython-312.opt-1.pyc";os.link(a,b)
    c=cache/"m.cpython-312.opt-2.pyc";os.link(a,c)
    rows=e.inventory([prefix,stdlib])
    assert all(rows[str(p)]["native_link_count"]==3 for p in (a,b,c))
    with pytest.raises(e.Hold):e.read(a)
    c.unlink()
    assert e.inventory([prefix,stdlib])[str(a)]["native_link_count"]==2
    outside=root/"outside.pyc";os.link(a,outside)
    with pytest.raises(e.Hold,match="hardlink closure"):e.inventory([prefix,stdlib])
    outside.unlink()
    a.chmod(0o666)
    with pytest.raises(e.Hold):e.inventory([prefix,stdlib])
    a.chmod(0o644)
    v=prefix/"bad.pyc";os.link(a,v)
    with pytest.raises(e.Hold):e.inventory([prefix,stdlib])
    v.unlink()
    a.unlink();b.unlink()
    x=stdlib/"module.py";x.write_bytes(b"source")
    os.link(x,stdlib/"other.py")
    with pytest.raises(e.Hold):e.inventory([prefix,stdlib])


def test_configured_base_identity_with_generic_python_fallback(root):
    # Real copied 3.12 interpreter; generic python3 points to actual 3.9.
    import subprocess
    old = Path(os.environ["ZOG_TEST_PYTHON39"]).resolve()
    assert subprocess.check_output([old,"-I","-B","-c","import sys;print(sys.version_info[:2])"],text=True).strip()=="(3, 9)"
    home=root/"base";home.mkdir()
    base=home/"python3.12";shutil.copyfile("/usr/bin/python3.12",base);base.chmod(0o755)
    (home/"python3").symlink_to(old)
    prefix=root/"venv";(prefix/"bin").mkdir(parents=True)
    interpreter=prefix/"bin/python";shutil.copyfile(base,interpreter);interpreter.chmod(0o755)
    probe="import json,os,sys,sysconfig;print(json.dumps(dict(version=sys.version,soabi=sysconfig.get_config_var('SOABI'),base_prefix=sys.base_prefix,kernel_executable=os.readlink('/proc/self/exe'),stdlib=sysconfig.get_path('stdlib'),platstdlib=sysconfig.get_path('platstdlib'),base_executable=os.path.realpath(sys._base_executable))))"
    direct=json.loads(subprocess.check_output([base,"-I","-B","-c",probe],text=True))
    cfg=prefix/"pyvenv.cfg"
    cfg.write_text(f"home = {home}\ninclude-system-site-packages = false\nversion = {direct['version'].split()[0]}\nexecutable = {base}\n")
    obs=json.loads(subprocess.check_output([interpreter,"-I","-B","-c",probe],text=True))
    assert obs["base_executable"]==str(old)
    assert obs["kernel_executable"]==str(interpreter)
    roots=[prefix,*sorted({Path(direct[k]).resolve() for k in ("stdlib","platstdlib")})]
    measured=e.inventory([prefix],[str(base)])
    assert e.base_identity(prefix,interpreter,measured,obs,roots)["configured_base"]==str(base)
    assert str(old) not in measured
    for key,value in [("version","3.9.25"),("kernel_executable",str(old)),("stdlib","/foreign"),("soabi","wrong")]:
        with pytest.raises(e.Hold):e.base_identity(prefix,interpreter,measured,dict(obs,**{key:value}),roots)
    with pytest.raises(e.Hold):e.base_identity(prefix,interpreter,measured,obs,[prefix])
    wrong=dict(measured);wrong[str(base)]=dict(wrong[str(base)],sha256="0"*64)
    with pytest.raises(e.Hold):e.base_identity(prefix,interpreter,wrong,obs,roots)
    cfg.write_text(cfg.read_text().replace(str(base),str(old)))
    with pytest.raises(e.Hold):e.base_identity(prefix,interpreter,measured,obs,roots)


def test_local_installation_without_identity_projection(monkeypatch):
    from contextlib import nullcontext
    from types import SimpleNamespace
    from zog.host_install import state_inspect
    record={"installation_id":"install","record_id":"record"}
    owner={"project_path":"/project"}
    association=dict(schema=1,installation_id="install",state_volume_id="volume",owner_selection=owner)
    cfg=dict(record={"path":"/etc/zog/host-install/installation.json","sha256":"a"*64},
             host_reference=None,state_reference={"path":"/etc/state-reference.json","sha256":"b"*64})
    selection=dict(installation_id="install",owner_selection=owner)
    calls=[]
    def bound(ref):
        assert ref in (cfg["record"],cfg["state_reference"])
        return e.canonical(record if ref==cfg["record"] else association),ref
    monkeypatch.setattr(e,"bound",bound)
    monkeypatch.setattr(state_inspect,"inspect_live",lambda:nullcontext(SimpleNamespace(
        bundle=dict(installation=record,bootstrap=dict(state=dict(state_volume_id="volume"))),
        recheck=lambda:calls.append("recheck"))))
    monkeypatch.setattr(e.subprocess,"run",lambda *a,**k:pytest.fail("identity subprocess invoked"))
    ir,report=e.local_installation(cfg,selection)
    assert calls==["recheck"]
    assert ir["host_public_fingerprint"] is None and ir["host_identity_reference"] is None
    assert report["scope"]=="local-installation-only" and report["projection"] is None
    with pytest.raises(e.Hold,match="explicit local-only"):
        e.local_installation(dict(cfg,host_reference={}),selection)
    with pytest.raises(e.Hold,match="installed record differs"):
        e.local_installation(cfg,dict(selection,installation_id="foreign"))
    association["state_volume_id"]="foreign"
    with pytest.raises(e.Hold,match="STATE association differs"):
        e.local_installation(cfg,selection)


def test_external_native_locale_mapping_closure(root):
    import mmap
    native = root/"native"
    native.mkdir()
    archive = native/"locale-archive"
    with archive.open("wb") as stream:
        stream.truncate(223542144)
    alias = native/"locale-archive.real"
    os.link(archive, alias)
    cache = native/"gconv-modules.cache"
    ctype = native/"LC_CTYPE"
    for p in (cache, ctype):
        p.write_bytes(b"native runtime data")
    names = [archive, alias, cache, ctype]
    with pytest.raises(e.Hold, match="hardlink closure"):
        e.inventory([], [archive, cache, ctype])
    measured = e.inventory([], names)
    assert measured[str(archive)]["inode"] == measured[str(alias)]["inode"]
    assert measured[str(archive)]["size"] == 223542144
    assert measured[str(archive)]["native_link_count"] == 2
    from contextlib import ExitStack
    with ExitStack() as stack:
        for p in (archive, cache, ctype):
            stream = stack.enter_context(p.open("rb"))
            stack.enter_context(mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ))
        lines = [line for line in Path("/proc/self/maps").read_text().splitlines()
                 if line.split(None,5)[-1] in {str(p) for p in names}]
        assert set(e.active_mappings(lines, measured)) == {str(archive),str(cache),str(ctype)}
        for p in (archive, cache, ctype):
            with pytest.raises(e.Hold, match="unmeasured active file mapping"):
                e.active_mappings(lines, {k:v for k,v in measured.items() if k!=str(p)})
        changed = {k:dict(v) for k,v in measured.items()}
        changed[str(cache)]["inode"] = [0,0]
        with pytest.raises(e.Hold, match="unmeasured active file mapping"):
            e.active_mappings(lines, changed)
        changed[str(cache)]["inode"] = [0,measured[str(cache)]["inode"][1]]
        with pytest.raises(e.Hold, match="active mapping device differs"):
            e.active_mappings(lines, changed)
        with pytest.raises(e.Hold, match="active mapping deleted"):
            e.active_mappings([lines[0]+" (deleted)"], measured)
    expected = {p: {k: row[k] for k in ("sha256", "size", "mode")}
                for p, row in measured.items()}
    e.compare_inventory(measured, expected)
    cache.write_bytes(b"changed native runtime data")
    with pytest.raises(e.Hold, match="installed bytes or mode differ"):
        e.compare_inventory(e.inventory([], names), expected)
    # A real mapped inode remains alive after its pathname is replaced.
    with cache.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ):
        replacement = native/"replacement"
        replacement.write_bytes(b"replacement native data")
        os.replace(replacement, cache)
        stale = [line for line in Path("/proc/self/maps").read_text().splitlines()
                 if line.split(None,5)[-1] == str(cache)+" (deleted)"]
        assert stale
        with pytest.raises(e.Hold, match="active mapping deleted"):
            e.active_mappings(stale, e.inventory([], names))
    os.link(archive, native/"unselected")
    with pytest.raises(e.Hold, match="hardlink closure"):
        e.inventory([], names)


def test_verify_cli_diagnostics(root, monkeypatch, capsys):
    from types import SimpleNamespace
    ref, selection, actual, backing, observed = setup(root)
    monkeypatch.setattr(e, "observe", observed)
    descriptor = e.collect(ref, root/"published")
    descriptor_ref = put(root/"descriptor.json", descriptor)
    monkeypatch.setattr(e.sys, "flags", SimpleNamespace(isolated=True, optimize=0))
    monkeypatch.setattr(e.sys, "dont_write_bytecode", True)
    args = ["--selection", ref["path"], "--expected-selection-sha256", ref["sha256"],
            "verify", "--descriptor", descriptor_ref["path"],
            "--expected-descriptor-sha256", descriptor_ref["sha256"]]
    assert e.main(args) == 0
    out = capsys.readouterr()
    assert json.loads(out.out) == e.verify(ref, descriptor)
    assert len(json.loads(out.out)) == 6
    assert out.err == ""
    (actual/"executable").write_bytes(b"changed")
    assert e.main(args) == 2
    out = capsys.readouterr()
    assert out.out == ""
    lines = out.err.splitlines()
    assert lines[0] == "HOLD: stale installed runtime, service, account or backing"
    assert json.loads(lines[1].removeprefix("DETAIL: ")) == {"reports":["runtime"],"operation":"verify"}
    args[-1] = "0"*64
    assert e.main(args) == 2
    out = capsys.readouterr()
    assert out.out == ""
    lines = out.err.splitlines()
    assert lines[0] == "HOLD: selected file digest differs"
    assert json.loads(lines[1].removeprefix("DETAIL: ")) == {
        "path":descriptor_ref["path"],"expected":"0"*64,"observed":descriptor_ref["sha256"],"operation":"verify"}


def test_inventory_candidate_cli_diagnostics(root, monkeypatch, capsys):
    from types import SimpleNamespace
    prefix = root/"runtime"
    prefix.mkdir()
    site = prefix/"site"
    site.mkdir()
    native = root/"native"
    native.write_bytes(b"native")
    request = dict(schema=1,kind="zog-compiler-runtime-inventory-request-v1",
        owner_selection={"project_path":str(root/"project")},
        runtime=dict(prefix=str(prefix),interpreter=str(prefix/"bin/python"),
                     site=str(site),wheels=[],native_roots=[],native_files=[str(native)],
                     native_aliases={}))
    monkeypatch.setattr(e.sys,"flags",SimpleNamespace(isolated=True,optimize=0))
    monkeypatch.setattr(e.sys,"dont_write_bytecode",True)
    def run(label, reason, stage):
        ref=put(root/(label+".json"),request)
        dest=root/(label+"-out")
        assert e.main(["--selection",ref["path"],"--expected-selection-sha256",ref["sha256"],
                       "inventory-candidate","--report-dir",str(dest)])==2
        out=capsys.readouterr()
        assert not out.out and not dest.exists()
        lines=out.err.splitlines()
        assert lines[0]=="HOLD: "+reason
        detail=json.loads(lines[1].removeprefix("DETAIL: "))
        assert detail["operation"]=="inventory-candidate"
        assert detail["stage"]==stage
        return detail
    native.chmod(0o666)
    assert run("mode","unprotected installation evidence path","file-measurement")["affected"]==str(native)
    native.chmod(0o644)
    alias=root/"alias"
    os.link(native,alias)
    assert run("links","native bytecode hardlink closure incomplete or changed","hardlink-group")["affected"]==str(native)
    alias.unlink()
    assert run("wheel","aggregate zog required, not component wheels","wheel-closure")["affected"]==str(site)
