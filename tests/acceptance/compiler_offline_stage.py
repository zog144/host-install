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
        (drops/"gateway-mounts.conf").write_bytes(b"[Unit]\nAfter=state.mount\n")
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
        # Deliberately retain evidence in artifact output, never the venv.
        output=Path("/work")/(a.profile+"-offline-stage-evidence.json")
        output.write_bytes(offline.canonical(report))
        print("ZOG_OFFLINE_FINAL_PREFIX_PASS",a.profile,release,report["installed_tree_sha256"],
              report["stage_receipt_sha256"],json.dumps(report["probe"],sort_keys=True),flush=True)
if __name__=="__main__":main()
