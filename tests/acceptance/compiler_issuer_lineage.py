"""One disposable AL2023 fixture with historical anchor -> R5 -> Fonts.

Actual installed helper code, files, installer and independent fixed verifiers.
Historical anchor uses a small synthetic historical runtime/approval; issuer
storage snapshot and systemd manager are simulated. No service start, real
issuer data, credential or protected Host is involved.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

from zog.host_install import compiler_release_offline as offline
from zog.host_install import compiler_controller_versioned_install as installer
from zog.host_install import compiler_issuer_persistence_binding as binding
from zog.host_install import issuer_guard_deploy as old
from zog.host_install import issuer_guard_lineage as guard
from zog.host_install import issuer_guard_lineage_deploy as deploy
from compiler_offline_stage import reviewed_transaction

SERVICE=offline.SERVICE
UNIT=installer.UNIT_DIR/SERVICE
DROPS=UNIT.with_name(SERVICE+".d")
ANCHOR="7f3df2dec4bb46d480754c58aa4c5113"
PREVIOUS=Path(binding.RETIRED_COMPILER_RUNTIME)
ISSUER=(b"[Service]\nExecStartPre=/usr/bin/python3.12 /opt/zog/host-install-issuer-persistence-20261023/guard.py verify\n"
        b"ReadOnlyPaths=/state/issuer\n")
GATEWAY=b"[Unit]\nAfter=state.mount\nRequires=state.mount\n"


def write(path,raw,mode=0o644):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_bytes(raw);path.chmod(mode)
    return path


def command(path,argv=None):
    return dict(path=str(path),argv=argv or str(path),flags=dict(ignore_errors="no",flags=""))


def effective(runtime):
    return dict(ExecStart=[command(runtime/"bin/root-control")],
                ExecStartPre=[command("/usr/bin/python3.12","/usr/bin/python3.12 /opt/zog/host-install-issuer-persistence-20261023/guard.py verify")],
                ReadOnlyPaths="/state/issuer",Requires="state.mount",After="state.mount")


def manager(args,**kwargs):
    assert args==["/usr/bin/systemctl","--no-pager","--all","show",
                  "--property=Id,LoadState,ActiveState,SubState,Job",SERVICE],args
    return subprocess.CompletedProcess(args,0,stdout=f"Id={SERVICE}\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nJob=\n")


def snapshot():
    return dict(filesystem_uuid="disposable",storage_inode=123,storage_owner=[1000020,1000020],
                storage_mode="0o700",hashes={str(UNIT):offline.sha(UNIT.read_bytes()),
                "/protected/fixture":"a"*64},storage_hashes={"fixture":"b"*64})


def loaded_output(eff):
    def serialize(commands):
        return " ".join("{ path="+x["path"]+" ; argv[]="+x["argv"]+
                       " ; ignore_errors=no ; pid=0 ; code=(null) ; status=0/0 }" for x in commands)
    values={**eff,"ExecStart":serialize(eff["ExecStart"]),"ExecStartPre":serialize(eff["ExecStartPre"]),
            "FragmentPath":str(UNIT),"DropInPaths":" ".join(str(p) for p in sorted(DROPS.iterdir())),
            "LoadState":"loaded"}
    return "".join(k+"="+v+"\n" for k,v in values.items())


def load_installed():
    # Execute actual installed helper module; only kernel/storage readback
    # inputs are substituted below. Import uses installed approved policy.
    spec=importlib.util.spec_from_file_location("fixture_installed_guard",old.BASE/"guard.py")
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def startup(expected,eff):
    module=load_installed()
    with patch.object(module,"snapshot",snapshot),patch.object(module,"verify_mounts",return_value={"fixture":True}),patch.object(
        module.subprocess,"check_output",return_value=loaded_output(eff)),patch.object(sys,"argv",[str(old.BASE/"guard.py"),"verify"]):
        module.main()
        assert module.verify_lineage(snapshot(),json.loads((old.BASE/"baseline.json").read_bytes()),
                                      module.approved_anchor((old.BASE/"baseline.json").read_bytes()))==expected


def historical_anchor(old_policy):
    for runtime in (PREVIOUS,installer.VERSIONS/ANCHOR):
        write(runtime/"bin/root-control",b"disposable historical compiler",0o755)
    write(UNIT,("[Service]\nExecStart="+str(PREVIOUS/"bin/root-control")+"\n").encode())
    write(DROPS/"issuer-persistence.conf",ISSUER)
    write(DROPS/"gateway-mounts.conf",GATEWAY)
    base=offline.canonical(snapshot())
    write(old.BASE/"baseline.json",base,0o400)
    original,successor,policy=old._source_tuple()
    assert offline.sha(old_policy) in deploy.PREVIOUS_POLICIES
    write(old.BASE/"guard.py",original,0o444)
    with patch.object(old,"_source_tuple",return_value=(original,successor,old_policy)):
        old.stage(runner=manager);old.activate(runner=manager)
    runtime=installer.VERSIONS/ANCHOR
    staged=runtime/"systemd"/SERVICE
    new=("[Service]\nExecStart="+str(runtime/"bin/root-control")+"\n").encode()
    write(staged,new)
    write(staged.with_name(SERVICE+".d")/"issuer-persistence.conf",ISSUER)
    write(staged.with_name(SERVICE+".d")/"gateway-mounts.conf",GATEWAY)
    with patch.object(installer,"_current_manager_composition",return_value=(effective(PREVIOUS),{})):
        receipt=installer.preserve(ANCHOR,service=SERVICE,original_runtime=str(PREVIOUS),runner=manager)
    directory=installer.BACKUPS/ANCHOR
    receipt_raw=(directory/"preservation.json").read_bytes()
    selected=dict(schema="zog-first-fonts-versioned-controller-selection-v1",release_id=ANCHOR,
        service=dict(name=SERVICE,active_unit=str(UNIT),staged_unit=str(staged),staged_sha256=offline.sha(new),
                     exec_start=str(runtime/"bin/root-control")),
        rollback=dict(unit_sha256=receipt["unit_sha256"],original_runtime=str(PREVIOUS)),
        composition=dict(original_fragment=receipt["original_fragment"],
                         selected_fragment=dict(path=str(staged),sha256=offline.sha(new),size=len(new),uid=0,gid=0,mode=0o644),
                         original_dropins=receipt["original_dropins"],
                         selected_dropins=installer._dropins(Path("/"),staged.with_name(SERVICE+".d")),
                         original_effective=effective(PREVIOUS),selected_effective=effective(runtime)))
    raw=offline.canonical(selected)
    selected_sha=offline.sha(raw)
    tx=dict(schema=installer.SCHEMA,release_id=ANCHOR,service=SERVICE,selection_sha256=selected_sha,
        old_unit_sha256=receipt["unit_sha256"],new_unit_sha256=offline.sha(new),
        old_dropins=selected["composition"]["original_dropins"],new_dropins=selected["composition"]["selected_dropins"],
        issuer_replacement_binding=binding.reviewed_replacement_binding(selected,selected_sha,receipt,ISSUER,ISSUER),
        state="selected")
    tx_raw=installer._json(tx)
    write(directory/"approved-selection.json",raw,0o600)
    write(directory/"selection-transaction.json",tx_raw,0o600)
    write(UNIT,new)
    # Exact old guard must accept this direct historical replacement.
    module=load_installed()
    with patch.object(module,"_live_issuer_evidence",wraps=module._live_issuer_evidence):
        assert module.verify_snapshot(snapshot(),json.loads(base))=="reviewed-selected"
    record=(old.ROLLBACK/"record.json").read_bytes()
    anchor=dict(schema=guard.ANCHOR_SCHEMA,release_id=ANCHOR,baseline_sha256=offline.sha(base),
                deployment_record_sha256=offline.sha(record),transaction_sha256=offline.sha(tx_raw),
                selection_sha256=selected_sha,preservation_sha256=offline.sha(receipt_raw),
                serving_unit_sha256=offline.sha(new))
    path=write(old.ROLLBACK/"fixture-owner-approved-anchor.json",offline.canonical(anchor),0o600)
    immutable={p:p.read_bytes() for p in (old.BASE/"baseline.json",old.ROLLBACK/"record.json",
                directory/"approved-selection.json",directory/"preservation.json",directory/"selection-transaction.json",
                old.ROLLBACK/"original-guard.py",old.ROLLBACK/"approved-successor.py",old.ROLLBACK/"approved-binding.py")}
    return path,immutable


def stage(profile,bundle,*,tag="sequential-fixture"):
    raw=(bundle/"manifest.json").read_bytes()
    release=offline.sha((profile+"-"+tag).encode())[:32]
    with tempfile.TemporaryDirectory(dir="/root",prefix="lineage-stage-") as tmp:
        directory=Path(tmp)
        protected=directory/"bundle";shutil.copytree(bundle,protected)
        unit=write(directory/"candidate.service",("[Service]\nExecStart="+str(installer.VERSIONS/release/"bin/root-control")+"\n").encode())
        drops=directory/"dropins"
        write(drops/"issuer-persistence.conf",ISSUER)
        write(drops/"gateway-mounts.conf",GATEWAY)
        python=Path("/usr/bin/python3.12")
        report=offline.stage(profile,release,protected,offline.sha(raw),python=str(python),
            python_sha256=offline.sha(python.resolve().read_bytes()),unit_template=unit,unit_sha256=offline.sha(unit.read_bytes()),
            dropins_directory=drops,dropins_sha256=offline.sha(offline.canonical(installer._dropins(Path("/"),drops))),
            runner=manager,reviewed=True)
    return report


def main():
    assert Path("/.dockerenv").is_file() and os.geteuid()==0
    sys.path.insert(0,str(old.BASE))
    r5,fonts,previous_policy=map(Path,sys.argv[1:])
    anchor,immutable=historical_anchor(previous_policy.read_bytes())
    expected=offline.sha(anchor.read_bytes())
    with patch.object(guard,"snapshot",snapshot),patch.object(guard,"verify_mounts",return_value={"fixture":True}),patch.object(
        guard.subprocess,"check_output",return_value=loaded_output(effective(installer.VERSIONS/ANCHOR))):
        # Exercise interrupted upgrade after new helper publication but before
        # durable active commit. Its real entrypoint must refuse startup.
        real_atomic=old._atomic
        def interrupted(path,raw,mode):
            if path==old.ROLLBACK/"lineage-upgrade.json":raise OSError("interrupted upgrade")
            return real_atomic(path,raw,mode)
        with patch.object(old,"_atomic",interrupted):
            try:deploy.upgrade(anchor,expected,runner=manager)
            except OSError as e:assert "interrupted upgrade" in str(e)
            else:raise AssertionError("upgrade interruption not injected")
        sys.modules.pop("compiler_issuer_persistence_binding",None)
        try:startup(ANCHOR,effective(installer.VERSIONS/ANCHOR))
        except AssertionError as e:assert "upgrade incomplete" in str(e)
        else:raise AssertionError("incomplete upgrade permitted startup")
        result=deploy.upgrade(anchor,expected,runner=manager)
        assert result["state"]=="active"
    startup(ANCHOR,effective(installer.VERSIONS/ANCHOR))
    first=stage("r5",r5)
    undo_r5=reviewed_transaction("r5",first,UNIT,installer.VERSIONS/ANCHOR,sequential=True,startup=startup)
    first_tx=installer.BACKUPS/first["release_id"]/"selection-transaction.json"
    first_selected=first_tx.read_bytes()
    second=stage("fonts",fonts)
    undo_fonts=reviewed_transaction("fonts",second,UNIT,installer.VERSIONS/first["release_id"],sequential=True,startup=startup)
    # A non-tip rollback must refuse before writing even a recovery receipt.
    before_unit=UNIT.read_bytes()
    second_tx=installer.BACKUPS/second["release_id"]/"selection-transaction.json"
    before_second=second_tx.read_bytes()
    try:undo_r5()
    except AssertionError as e:assert "rollback target is not the current lineage tip" in str(e)
    else:raise AssertionError("ancestor rollback accepted")
    assert UNIT.read_bytes()==before_unit and first_tx.read_bytes()==first_selected and second_tx.read_bytes()==before_second
    altered=json.loads(before_second)
    altered["issuer_lineage_predecessor"]["predecessor_transaction_sha256"]="0"*64
    write(second_tx,installer._json(altered),0o600)
    try:startup(second["release_id"],effective(installer.VERSIONS/second["release_id"]))
    except AssertionError as e:assert "explicit predecessor transaction binding differs" in str(e)
    else:raise AssertionError("substituted predecessor transaction accepted")
    write(second_tx,before_second,0o600)
    # A branch is not chosen by live hash or timestamp. Add a duplicate
    # selected record with a foreign release ID: it must HOLD, not pick tip.
    extra=installer.BACKUPS/("b"*32)
    tx=json.loads((installer.BACKUPS/second["release_id"]/"selection-transaction.json").read_bytes())
    tx["release_id"]=extra.name
    write(extra/"selection-transaction.json",installer._json(tx),0o600)
    try:startup(second["release_id"],effective(installer.VERSIONS/second["release_id"]))
    except (AssertionError,OSError,KeyError,binding.IssuerBindingHold):pass
    else:raise AssertionError("ambiguous selected history permitted startup")
    shutil.rmtree(extra)
    undo_fonts()
    undo_r5()
    # Two complete and independently verified R5 selections sharing the
    # exact historical parent form a genuine fork, even if one matches the
    # live unit. Inject the retained first selected transaction only in
    # this disposable negative case; both candidates/receipts remain intact.
    first_restored=first_tx.read_bytes()
    alternate=stage("r5",r5,tag="fork-negative")
    undo_alternate=reviewed_transaction("r5",alternate,UNIT,installer.VERSIONS/ANCHOR,sequential=True,startup=startup)
    write(first_tx,first_selected,0o600)
    try:startup(alternate["release_id"],effective(installer.VERSIONS/alternate["release_id"]))
    except AssertionError as e:assert "ambiguous or disconnected compiler lineage" in str(e)
    else:raise AssertionError("two fully bound selected successors accepted")
    write(first_tx,first_restored,0o600)
    undo_alternate()
    for path,raw in immutable.items():assert path.read_bytes()==raw,path
    print("ZOG_ISSUER_LINEAGE_SEQUENTIAL_PASS",ANCHOR,first["release_id"],second["release_id"],flush=True)


if __name__=="__main__":main()
