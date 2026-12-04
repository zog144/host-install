"""Actual offline staging in disposable AL2023, with simulated service manager.

No live service, Project, credentials or original rollback history. Exact
producer and wheels from the same workflow; all filesystem/pip/provenance
operations real. Native systemd and protected backing remain Work gates.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from unittest.mock import patch
from zog.host_install import compiler_release_offline as offline
from zog.host_install import compiler_controller_versioned_install as installer

def reviewed_transaction(profile, report, active, previous, *, sequential=False, startup=None):
    """Actual installer and fixed independent verifier; only manager simulated."""
    from zog.host_deploy import fonts_unit_composition as composition
    from zog.host_deploy import fonts_versioned_runtime as core
    from zog.host_deploy.compiler_release_profiles import pins
    verifier = offline.reviewed_verifier(profile)
    release = report["release_id"]
    dest = installer.VERSIONS/release
    backup = installer.BACKUPS/release
    service = offline.SERVICE
    drops = active.with_name(service+".d")
    drops.mkdir(exist_ok=sequential)
    staged_drops = dest/"systemd"/(service+".d")
    if not sequential:
        for name in ("gateway-mounts.conf", "issuer-persistence.conf"):
            shutil.copy2(staged_drops/name, drops/name)
        (drops/"60-retiring.conf").write_bytes(
            ("[Service]\nReadOnlyPaths="+str(previous)+"\n").encode())
    old_exe = previous/"bin/root-control"
    if not sequential:
        old_exe.parent.mkdir()
        old_exe.write_bytes(b"disposable old compiler executable")
        old_exe.chmod(0o755)
    else:assert old_exe.is_file()
    active.chmod(0o644)
    original = active.read_bytes()
    staged = (dest/"systemd"/service).read_bytes()
    def command(path, argv=None):
        return dict(path=str(path),argv=argv or str(path),
                    flags=dict(ignore_errors="no",flags=""))
    def effective(exe, *, old):
        prestart=command("/usr/bin/test","/usr/bin/test -d /state/issuer") if not sequential else command("/usr/bin/python3.12","/usr/bin/python3.12 /opt/zog/host-install-issuer-persistence-20261023/guard.py verify")
        return dict(ExecStart=[command(exe)],
                    ExecStartPre=[prestart],
                    ReadOnlyPaths="/state/issuer"+(" "+str(previous) if old and not sequential else ""),
                    Requires="state.mount",After="state.mount")
    original_effective=effective(old_exe,old=True)
    selected_effective=effective(dest/"bin/root-control",old=False)
    original_dropins=installer._dropins(Path("/"),drops)
    loaded={}
    def refresh():
        loaded["masked"]=active.is_symlink()
        loaded["body"]=None if loaded["masked"] else active.read_bytes()
        loaded["names"]=sorted(p.name for p in drops.iterdir())
    refresh()
    def manager(args,**kwargs):
        if args==["/usr/bin/systemctl","daemon-reload"]:
            refresh()
            return subprocess.CompletedProcess(args,0)
        if args==["/usr/bin/systemctl","--no-pager","--all","show",
                  "--property=Id,LoadState,ActiveState,SubState,Job",service]:
            state="masked" if loaded["masked"] else "loaded"
            return subprocess.CompletedProcess(args,0,stdout=
                f"Id={service}\nLoadState={state}\nActiveState=inactive\nSubState=dead\nJob=\n")
        if args==["/usr/bin/systemctl","show","--no-pager",
                  "--property=DropInPaths","--property=LoadState",service]:
            return subprocess.CompletedProcess(args,0,stdout=
                "LoadState=loaded\nDropInPaths="+" ".join(str(drops/n) for n in loaded["names"])+"\n")
        raise AssertionError("unexpected simulated manager request: "+repr(args))
    checks=[]
    def verify_loaded(name,*,fragment,names,expected):
        assert name==service and fragment==str(active) and not loaded["masked"]
        assert sorted(names)==loaded["names"]
        assert loaded["body"]==active.read_bytes()
        assert expected==(original_effective if loaded["body"]==original else selected_effective)
        checks.append((loaded["body"],tuple(loaded["names"])))
        return {"process_metadata":{}}
    with patch.object(installer,"_current_manager_composition",
                      return_value=(original_effective,{})), patch.object(
                      composition,"verify_loaded",verify_loaded):
        custody=installer.preserve(release,service=service,original_runtime=str(previous),runner=manager)
        receipt_path=backup/"preservation.json"
        receipt=receipt_path.read_bytes()
        capture=verifier.capture_installed_inventory(release)
        assert capture["installed_tree_sha256"]==report["installed_tree_sha256"]
        files=[]
        for role in verifier.SELECTED_SOURCES:
            files.append(dict(role=role+"-module",**capture["modules"][role+"-module"]))
            record=dest/report["installed"][role]["record"]
            files.append(dict(role=role+"-record",path=str(record),
                              sha256=offline.sha(record.read_bytes()),size=record.stat().st_size))
        launcher=dest/"bin/root-control"
        files.append(dict(role="launcher",path=str(launcher),
                          sha256=offline.sha(launcher.read_bytes()),size=launcher.stat().st_size))
        staged_unit=dest/"systemd"/service
        selection=dict(schema=verifier.SCHEMA,contract=verifier.CONTRACT,release_id=release,
            sources=verifier.SELECTED_SOURCES,wheelhouse_manifest_sha256=report["manifest_sha256"],
            service=dict(name=service,active_unit=str(active),staged_unit=str(staged_unit),
                         staged_sha256=offline.sha(staged),exec_start=str(launcher)),
            rollback=dict(saved_unit=str(backup/service),saved_runtime_root=str(backup/"previous-runtime"),
                preservation_sha256=offline.sha(receipt),**{k:custody[k] for k in (
                    "original_runtime","unit_sha256","runtime_tree_sha256","legacy_inventory_schema",
                    "legacy_inventory_sha256","python_interpreter_chain")}),
            composition=dict(original_fragment=custody["original_fragment"],
                selected_fragment=dict(path=str(staged_unit),sha256=offline.sha(staged),
                    size=len(staged),mode=0o644,uid=0,gid=0),
                original_dropins=original_dropins,selected_dropins=report["dropins"],
                original_effective=original_effective,selected_effective=selected_effective),
            files=files,installed_tree_sha256=capture["installed_tree_sha256"],
            lane=dict(name=pins(profile)["lane"],specification_sha256="a"*64,enabled=False))
        selection_dir=Path(core.SELECTIONS)
        selection_dir.mkdir(parents=True,exist_ok=True,mode=0o700)
        approval=selection_dir/(release+".json")
        raw=verifier.selection_bytes(selection)
        approval.write_bytes(raw);approval.chmod(0o600)
        digest=offline.sha(raw)
        opts=dict(profile=profile,stage_receipt_sha256=report["stage_receipt_sha256"],runner=manager)
        # A rehashed foreign receipt still cannot substitute the actual predecessor.
        foreign=dict(custody,original_runtime=str(installer.VERSIONS/("e"*32)))
        receipt_path.write_bytes(installer._json(foreign))
        bad=dict(selection,rollback=dict(selection["rollback"],
                 preservation_sha256=offline.sha(receipt_path.read_bytes())))
        bad_raw=verifier.selection_bytes(bad);approval.write_bytes(bad_raw)
        try:
            installer.select(approval,offline.sha(bad_raw),**opts)
        except installer.CompilerInstallerHold as error:
            assert "foreign predecessor" in str(error),str(error)
        else:
            raise AssertionError("foreign predecessor accepted")
        assert active.read_bytes()==original and not (backup/"selection-transaction.json").exists()
        receipt_path.write_bytes(receipt);approval.write_bytes(raw)
        tx=installer.select(approval,digest,**opts)
        assert tx["state"]=="selected" and active.read_bytes()==staged
        assert tx["release_review"]["preservation_sha256"]==offline.sha(receipt)
        if startup is not None:startup(release,selected_effective)
        actual_inspect=verifier.inspect_restored
        guard=drops/composition.GUARD_NAME
        def rollback_now():
            refresh()
            def interrupt(selection):
                assert guard.is_file() and active.read_bytes()==original
                actual_inspect(selection)
                raise OSError("interrupted after guarded rollback verification")
            with patch.object(composition,"verify_loaded",verify_loaded), patch.object(verifier,"inspect_restored",interrupt):
                try:installer.restore(approval,digest,**opts)
                except OSError as error:assert "interrupted after guarded" in str(error)
                else:raise AssertionError("rollback interruption not injected")
            assert guard.is_file() and active.read_bytes()==original
            assert json.loads((backup/"selection-transaction.json").read_bytes())["state"]=="restoring"
            if startup is not None:
                try:startup(previous.name,original_effective)
                except AssertionError as error:assert "interrupted" in str(error)
                else:raise AssertionError("interrupted startup unexpectedly passed")
            with patch.object(composition,"verify_loaded",verify_loaded):
                tx=installer.restore(approval,digest,**opts)
            assert tx["state"]=="restored" and not guard.exists()
            assert active.read_bytes()==original and installer._dropins(Path("/"),drops)==original_dropins
            assert receipt_path.read_bytes()==receipt
            assert any(body==original and composition.GUARD_NAME in names for body,names in checks)
            assert checks[-1]==(original,tuple(sorted(p.name for p in drops.iterdir())))
            if startup is not None:startup(previous.name,original_effective)
            print("ZOG_FIXED_PROFILE_GUARDED_ROLLBACK_PASS",profile,release,flush=True)
        if sequential:return rollback_now
        rollback_now()


def main():
    p=argparse.ArgumentParser()
    p.add_argument("profile",choices=offline.PROFILES)
    p.add_argument("bundle",type=Path)
    p.add_argument("--reviewed-wheelhouse",action="store_true")
    a=p.parse_args()
    assert Path("/.dockerenv").is_file() and os.geteuid()==0
    active=installer.UNIT_DIR/offline.SERVICE
    active.parent.mkdir(parents=True,exist_ok=True)
    assert not active.exists()
    previous=installer.VERSIONS/("f"*32)
    previous.mkdir(parents=True,mode=0o700)
    (previous/"original").write_bytes(b"actual predecessor fixture unchanged")
    original=("[Service]\nExecStart="+str(previous/"bin/root-control")+"\n").encode()
    active.write_bytes(original)
    # The only simulated part is PID1 read-only status. No restart/reload,
    # select, restore or actual Project operation is possible in this test.
    def manager(args,**kwargs):
        assert args==["/usr/bin/systemctl","--no-pager","--all","show",
                      "--property=Id,LoadState,ActiveState,SubState,Job",offline.SERVICE]
        return subprocess.CompletedProcess(args,0,
             stdout=f"Id={offline.SERVICE}\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nJob=\n")
    with tempfile.TemporaryDirectory(prefix="offline-stage-tests-",dir="/root") as temp:
        root=Path(temp)
        bundle=root/"bundle";shutil.copytree(a.bundle,bundle)
        m=json.loads((bundle/"manifest.json").read_bytes())
        digest=offline.sha((bundle/"manifest.json").read_bytes())
        release=offline.sha((m["reference_release_id"]+"native-stage-test").encode())[:32]
        unit=root/"candidate.service"
        drops=root/"dropins";drops.mkdir()
        (drops/"gateway-mounts.conf").write_bytes(b"[Unit]\nAfter=state.mount\nRequires=state.mount\n")
        if a.reviewed_wheelhouse:
            (drops/"issuer-persistence.conf").write_bytes(
                b"[Service]\nExecStartPre=/usr/bin/test -d /state/issuer\nReadOnlyPaths=/state/issuer\n")
        drop_hash=offline.sha(offline.canonical(installer._dropins(Path("/"),drops)))
        python=Path("/usr/bin/python3.12")
        python_sha=offline.sha(python.resolve().read_bytes())
        def inputs(rid):
            body=f"[Service]\nExecStart={installer.VERSIONS/rid/'bin/root-control'}\n".encode()
            unit.write_bytes(body)
            return dict(python=str(python),python_sha256=python_sha,unit_template=unit,unit_sha256=offline.sha(body),
                        dropins_directory=drops,dropins_sha256=drop_hash,runner=manager,
                        reviewed=a.reviewed_wheelhouse)
        def refuse(rid,path,hash_,opts,why):
            try:offline.stage(a.profile,rid,path,hash_,**opts)
            except (ValueError,installer.CompilerInstallerHold, OSError) as e:
                assert why in str(e),(why,str(e))
            else:raise AssertionError("unexpected stage success: "+why)
        old_tree=installer._inventory(Path("/"),previous)
        opts=inputs(release)
        refuse(release,bundle,"0"*64,opts,"independently selected package run"
               if a.reviewed_wheelhouse else "independent manifest digest")
        assert not (installer.VERSIONS/release).exists()
        refuse(release,bundle,digest,{**opts,"unit_sha256":"0"*64},"reviewed unit bytes")
        refuse(release,bundle,digest,{**opts,"dropins_sha256":"0"*64},"reviewed drop-in")
        refuse(release,bundle,digest,{**opts,"python_sha256":"0"*64},"interpreter bytes")
        damaged=root/"damaged";shutil.copytree(bundle,damaged)
        filename=m["wheels"]["root-control"]["filename"]
        with (damaged/"wheels"/filename).open("ab") as f:f.write(b"foreign")
        refuse(release,damaged,digest,opts,"wheel bytes differ")
        assert not (installer.VERSIONS/release).exists()
        bad_reference=root/"bad-reference";shutil.copytree(bundle,bad_reference)
        altered=json.loads((bad_reference/"manifest.json").read_bytes())
        altered["reference_installed"]["root-control"]["module_sha256"]="0"*64
        raw=offline.canonical(altered);(bad_reference/"manifest.json").write_bytes(raw)
        refuse(release,bad_reference,offline.sha(raw),opts,"independently selected package run"
               if a.reviewed_wheelhouse else "reference module or RECORD identity differs")
        linked=root/"linked";shutil.copytree(bundle,linked)
        (linked/"wheels"/filename).unlink();(linked/"wheels"/filename).symlink_to(bundle/"wheels"/filename)
        refuse(release,linked,digest,opts,"unsafe protected stage input")
        assert not (installer.VERSIONS/release).exists()
        if a.profile=="fonts":
            missing=root/"missing";shutil.copytree(bundle,missing)
            changed=json.loads((missing/"manifest.json").read_bytes())
            wheel=changed["wheels"].pop("build-record")
            (missing/"wheels"/wheel["filename"]).unlink()
            changed["sources"].pop("build-record");changed["reference_installed"].pop("build-record")
            raw=offline.canonical(changed);(missing/"manifest.json").write_bytes(raw)
            refuse(release,missing,offline.sha(raw),opts,"independently selected package run"
                   if a.reviewed_wheelhouse else "incomplete wheel set")
            assert not (installer.VERSIONS/release).exists()
        report=offline.stage(a.profile,release,bundle,digest,**opts)
        dest=installer.VERSIONS/release
        assert report["installed_tree_sha256"]==installer._inventory(Path("/"),dest)
        assert report["stage_receipt_sha256"]==offline.sha((dest/"offline-stage.json").read_bytes())
        assert report["execution_authorized"] is False and report["installed_selection_reviewed"] is False
        if a.reviewed_wheelhouse:
            assert report["schema"]==offline.REVIEWED_STAGE_SCHEMA
            assert report["independent_wheelhouse"]["run_id"]==offline.REVIEWED_RUN
            assert report["independent_wheelhouse"]["artifact_id"]==offline.REVIEWED_PROFILES[a.profile][1]
            with installer._lock(Path("/")):
                assert offline.read_reviewed_stage(a.profile,release,report["stage_receipt_sha256"],
                         report["installed_tree_sha256"])==json.loads((dest/"offline-stage.json").read_bytes())
        else:
            assert report["schema"]==offline.STAGED_SCHEMA and "independent_wheelhouse" not in report
        assert report["probe"]["executable"]==str(dest/"venv/bin/python")
        assert report["probe"]["provenance_fixture"]==(a.profile=="fonts")
        assert set(report["installed"])==set(offline.versions(a.profile))
        if a.profile=="fonts":
            assert report["probe"]["origins"]["build-record"]==str(dest/"venv/lib/python3.12/site-packages/zog/build_record/__init__.py")
            assert report["probe"]["fixture_record_id"].startswith("sha256:")
        else:
            assert report["probe"]["fixture_record_id"] is None
        assert (dest/"bin/root-control").read_bytes()==(dest/"venv/bin/root-control").read_bytes()
        assert not (installer.BACKUPS/release).exists()
        receipt=(dest/"offline-stage.json").read_bytes()
        refuse(release,bundle,digest,opts,"release or rollback already exists")
        assert (dest/"offline-stage.json").read_bytes()==receipt
        assert report["installed_tree_sha256"]==installer._inventory(Path("/"),dest)
        # An interrupted install never publishes a completion receipt and
        # must not be retried under the same final release ID.
        partial=offline.sha((release+"interrupted").encode())[:32]
        partial_opts=inputs(partial)
        def interrupted(profile,runtime,*args,**kwargs):
            (runtime/"partial").write_bytes(b"retained uncertain bytes")
            raise OSError("injected interrupted pip")
        with patch.object(offline,"install_wheels",interrupted):
            refuse(partial,bundle,digest,partial_opts,"injected interrupted pip")
        incomplete=installer.VERSIONS/partial
        assert not (incomplete/"offline-stage.json").exists()
        refuse(partial,bundle,digest,partial_opts,"release or rollback already exists")
        assert (incomplete/"partial").read_bytes()==b"retained uncertain bytes"
        assert installer._inventory(Path("/"),previous)==old_tree and active.read_bytes()==original
        if a.reviewed_wheelhouse:
            reviewed_transaction(a.profile,report,active,previous)
        # Deliberately retain evidence in artifact output, never the venv.
        output=Path("/work")/(a.profile+"-offline-stage-evidence.json")
        output.write_bytes(offline.canonical(report))
        print("ZOG_OFFLINE_FINAL_PREFIX_PASS",a.profile,release,report["installed_tree_sha256"],
              report["stage_receipt_sha256"],json.dumps(report["probe"],sort_keys=True),flush=True)
if __name__=="__main__":main()
