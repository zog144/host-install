"""Installed additive plan and launcher invocation, disposable CI only.

Fixture preparation uses the accepted PR53 synthetic source-custody helpers;
the actual planning and refusal subprocesses execute the installed aggregate
under -I -B, without injected sources or monkeypatches. A separate real-GCC fixture supplies an observed descendant plan for protected
publication with only external native admission observations substituted.
No positive native freshness, grant or adoption authority is asserted.
"""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

from zog.host_install import compiler_installation_evidence as e
from zog.host_deploy import compiler_adoption_authority as a
from zog.image_build.metadata import identity


def put(directory, name, value):
    p=directory/name
    p.write_bytes(e.canonical(value))
    return p


def fixture(work, protected, tests, pytest_site, trusted_historical=False, filesystem_only=False):
    # Test-only helper imports, never inherited by the actual CLI.
    sys.path.extend([str(tests),str(pytest_site)])
    from test_provenance import Scenario
    from test_generation_provenance import promoted_fixture
    from test_compiler_extension import write_recipes
    from zog.image_build import ImageBuild
    from zog.image_build.runner import BoxControlRunner,BuildExecutionResult
    from zog.image_build.integrity import DEVELOPMENT
    from zog.image_build.portable_generation import export
    from zog.image_build.portable_import import import_generation
    from zog.image_build.portable_adoption import inspect_adoption
    from zog.image_build.portable_authority import _boot
    # Metadata-only stand-in for a complete GCC closure. PR50 separately
    # proves real C compilation; these bytes must never be executed.
    base=work/"compiler-layout";base.mkdir()
    for name in ("usr/bin/gcc","usr/bin/cc","usr/bin/as","usr/bin/ld",
                 "usr/include/stdio.h","usr/lib/gcc/cc1","usr/lib/gcc/collect2",
                 "usr/lib/libc.so.6","usr/lib/libc.so","usr/lib/libgcc.a",
                 "usr/lib/crt1.o","lib64/ld-linux-x86-64.so.2"):
        p=base/name;p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(b"fixture metadata only; not executable");p.chmod(0o644)
    source=Scenario(work/"origin")
    (source.builder.package_dir/"fixture/produce-manifest.py").write_text(
        repr(dict(trees=["usr","lib64"],required=["usr/bin/gcc","usr/include/stdio.h"])))
    def prepare_output(req):
        if req.command[-1]=="install":shutil.copytree(base,req.output,dirs_exist_ok=True)
        return BuildExecutionResult("fixture","origin-"+req.command[-1],0,True,"journal")
    source.builder=ImageBuild(package_dir=source.builder.package_dir,state_dir=source.builder.state,
        provenance=source.provenance,runner=BoxControlRunner(execute=prepare_output),integrity_policy=DEVELOPMENT)
    selected=source.builder.ensure(["fixture"],toolchain=promoted_fixture(source))
    if trusted_historical:
        # Missing exact historical recipe/inventory are bound to unchanged
        # original canonical descriptors; never synthesize the old bytes.
        bundle=source.provenance.store.bundle([selected.manifest["build_record"]["record"]])
        root_record=bundle["records"][selected.manifest["build_record"]["record"]]["data"]
        assembly_inputs=bundle["records"][selected.manifest["build_record"]["inputs"]]["data"]
        missing={assembly_inputs["recipe"]["digest"],root_record["inventory"]["digest"]}
        assert len(missing)==2
        for digest in missing:
            (source.provenance.root/"artifacts"/digest[7:]).unlink()
    if filesystem_only:
        # PR56 must not recover or consume the original canonical history.
        # The retained compiler's software bytes and original descriptive
        # manifest are the imported baseline, not historical Build Records.
        shutil.rmtree(source.provenance.root)
        assert not source.provenance.root.exists()
    project=work/"project";project.mkdir()
    state=project/"state";state.mkdir()
    package,prov=write_recipes(project,state)
    owner=[os.geteuid(),os.getegid()]
    importer=ImageBuild(package_dir=package,state_dir=state,provenance=prov,integrity_policy=DEVELOPMENT)
    envelope=work/"transfer"
    with tempfile.TemporaryFile() as stream:
        if filesystem_only:
            from zog.image_build import filesystem_transfer
            from zog.image_build.compiler_baseline import stage
            transfer=filesystem_transfer.export(source.builder.state,selected.generation,envelope,stream,
                                                source_owner=tuple(owner))
            stream.seek(0)
            staging=work/"received"
            filesystem_transfer.receive(envelope,staging,stream,
                expected_id=transfer["transfer_id"],destination_owner=tuple(owner))
            stage(importer,staging,expected_id=transfer["transfer_id"],
                expected_source=["host-a","project-a"],destination_owner=tuple(owner))
            assert not staging.exists()
        else:
            transfer=export(source.builder,selected.generation,envelope,stream,source_owner=tuple(owner),
                            trusted_historical=trusted_historical)
            stream.seek(0)
            import_generation(importer,envelope,stream,expected_id=transfer["transfer_id"],
                expected_source=["host-a","project-a"],destination_owner=tuple(owner),
                trusted_historical=trusted_historical)
    generation=selected.generation
    target=state/"image-build/generations"/generation
    def publish(name,value):
        stage=put(work,"stage-"+name,value);p=protected/name
        subprocess.run(["sudo","-n","install","-o","root","-g","root","-m","0444",stage,p],check=True)
        return dict(path=str(p),sha256=e.sha(p.read_bytes()))
    reports={}
    for role in e.ROLES:
        r=publish(role+".json",{"fixture_only":True,"role":role})
        reports[role]=dict(r,size=Path(r["path"]).stat().st_size)
    record=publish("installed-record.json",{"fixture_only":True})
    backing={k:e.backing(p)[0] for k,p in (("project",project),("state",state))}
    owner_selection=dict(project_path=str(project),state_path=str(state),project_owner=owner,controller_peer=owner,
        state_backing=dict(backend="root-directory",filesystem_uuid="fixture",partition_uuid="fixture",device_identity="fixture",mount_path="/",mount_root="/"))
    summary=publish("installation.json",dict(schema=1,kind=e.KIND,host_id="host-b",installation_id="fixture-only",
        project_id="project-b",purpose="ordinary-compiler-input",observed_at=int(time.time()),boot_id=_boot(),
        architecture=platform.machine(),selection_sha256="1"*64,owner_selection=owner_selection,
        installation_record=dict(record,record_id="fixture",host_identity_reference=record["path"],
          host_public_fingerprint="2"*64,state_identity_reference=record["path"]),
        backing=backing,reports=reports,result="observed-matches-selected-installation",
        execution_authorized=False,grant_authorized=False,native_compiler_accepted=False))
    desc=dict(identity="fixture-only",evidence_path=summary["path"],evidence_sha256=summary["sha256"])
    subject=inspect_adoption(importer,generation,expected_transfer_id=transfer["transfer_id"],
        destination_owner=tuple(owner),controller_peer=tuple(owner),installation=desc)
    if trusted_historical:
        assert subject["trusted_historical"] is True
        assert subject["historical_omissions"]==transfer["historical_omissions"]
        assert {r["digest"] for r in subject["historical_omissions"]}>=missing
        assert subject["provenance_root"]==selected.manifest["build_record"]["record"]
        assert subject["manifest_sha256"]==transfer["manifest_sha256"]
    elif filesystem_only:
        assert subject["mode"]=="filesystem-only" and "provenance_root" not in subject
        assert subject["baseline"]["historical_production"]=="unverified"
        assert subject["baseline"]["inherited_packages"]==["fixture"]
        descriptor=state/"image-build/imports"/generation/"compiler-baseline.json"
        assert hashlib.sha256(descriptor.read_bytes()).hexdigest()==subject["baseline_id"]
        assert subject["manifest_sha256"]==transfer["manifest_sha256"]
    else:
        assert "trusted_historical" not in subject
    approval=dict(schema=1,kind="portable-generation-adoption-approval-v1",subject=subject,authority="disposable fixture")
    selector=dict(schema=1,kind=a.KIND,phase="pending",boot_id=_boot(),state_path=str(state),package_dir=str(package),
        selection=dict(generation=generation,approval_id=identity(approval)),installation=desc,
        approval=publish("approval.json",approval),provenance_config=publish("provenance.json",prov.configuration()),
        controller_config=publish("controller.json",dict(project_root=str(project),socket_path=str(work/"absent-controller.sock"),
            startup_timeout_seconds=10,execution_timeout_seconds=10,termination_grace_seconds=5,wait_timeout_seconds=1,
            transport_timeout_seconds=10,resource_limits={"thread-count-maximum":32,"memory-maximum-bytes":1073741824})))
    publish("current.json",selector)
    common=[sys.executable,"-I","-B","-m","zog.image_build","--package-dir",str(package),"--state-dir",str(state),
            "--protected-adoption-selection",str(protected/"current.json"),"--provenance-config",selector["provenance_config"]["path"],
            "--controller-config",selector["controller_config"]["path"],"--integrity-policy","development","--compilation-environment","shared"]
    # Actual installed CLI adoption of explicitly synthetic fixture only.
    receipt=json.loads(subprocess.check_output([*common,"generation-adopt",generation,"--approval",selector["approval"]["path"],
        "--expected-approval-id",selector["selection"]["approval_id"]],env=a.ENV,cwd="/",text=True))
    selector["phase"]="current";publish("current.json",selector)
    if trusted_historical or filesystem_only:
        assert receipt["approval"]==approval and receipt["approval_id"]==identity(approval)
        assert receipt["status"]=="accepted-custody-for-compiler-review"
        assert (target/"manifest.json").read_bytes()==(envelope/"manifest.json").read_bytes()
        print("AGGREGATE_INSTALLED_"+("BASELINE" if filesystem_only else "TRUSTED")+"_PROTECTED_ADOPTION_PASS",flush=True)
    put(work,"fixture.json",dict(selector=selector,approval=approval,receipt=receipt,target=str(target),owner_selection=owner_selection))


def resume_fixture(work, protected, plan_path):
    from zog.image_build import ImageBuild
    from zog.image_build.configuration import configured_runner
    from zog.image_build.provenance import Provenance
    from zog.image_build.portable_authority import CurrentSelection
    from zog.image_build.filesystem import inventory
    info=json.loads((work/"fixture.json").read_bytes());s=info["selector"]
    plan=json.loads(plan_path.read_bytes())
    current=CurrentSelection(protected/"current.json",state=s["state_path"],package_dir=s["package_dir"],
        provenance_path=s["provenance_config"]["path"],controller_path=s["controller_config"]["path"])
    b=ImageBuild(package_dir=s["package_dir"],state_dir=s["state_path"],integrity_policy="development",
        compilation_environment="shared",provenance=Provenance.from_configuration(s["state_path"],current.provenance),
        runner=configured_runner(s["controller_config"]["path"],s["state_path"]),
        compiler_adoption=s["selection"],adoption_authority=current,extend_compiler=True)
    pid=plan["opening"]["pipeline_id"]
    d=Path(s["state_path"])/"image-build/pipelines"/pid
    d.mkdir(parents=True)
    shutil.copytree(s["package_dir"],d/"package")
    # Deliberately inert fixture record: mismatch must fail before any
    # continuation or controller contact. Never attempt matching resume.
    put(d,"pipeline.json",dict(schema=1,pipeline_id=pid,operation="image",selection=info["target"],
        arguments={"targets":["alpha"]},recipes=inventory(d/"package"),policy=b._policy(),
        status="prepared",attempts={},compiler_lineage=plan["compiler_lineage"],adopted_open_plan=plan,
        shared_open_plan=plan["opening"]))
    assert b._policy()["extend_compiler"] is True


def main():
    assert os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    root,home=map(Path,sys.argv[1:3]);uid,gid=map(int,sys.argv[3:5]);tests,pytest_site=map(Path,sys.argv[5:7])
    work=Path(tempfile.mkdtemp(prefix="compiler-extension-fixture-",dir=home));os.chown(work,uid,gid)
    protected=root/"extension-authority";protected.mkdir(mode=0o755)
    def child(*args):
        return subprocess.run([sys.executable,"-I","-B",__file__,*map(str,args)],user=uid,group=gid,extra_groups=[],env=a.ENV,cwd="/",check=True)
    try:
        child("fixture",work,protected,tests,pytest_site)
        info=json.loads((work/"fixture.json").read_bytes());s=info["selector"]
        journal=dict(decision=dict(interpreter=dict(path=sys.executable,sha256=e.sha(Path(sys.executable).read_bytes())),
            owner_selection=info["owner_selection"],approval=info["approval"]),receipt=identity(info["receipt"]))
        auth=a.Authority(protected)
        generation=s["selection"]["generation"]
        def plan_for(extend):
            result=auth.producer(journal,s,["plan-shared",info["target"],"alpha"],capture=True,extend_compiler=extend)
            plan=json.loads(result.stdout)
            assert auth.check_plan(journal,s,a.canonical(plan))==plan
            assert plan.get("extend_compiler",False) is extend
            return plan
        def reject(raw,reason):
            try:auth.check_plan(journal,s,a.canonical(raw))
            except a.AuthorityError as exc:assert reason in str(exc),str(exc)
            else:raise AssertionError("invalid extension plan accepted")
        with auth.locked():
            ordinary,extended=plan_for(False),plan_for(True)
            assert set(ordinary)=={"schema","nonce","compiler_lineage","opening"}
            assert set(extended["opening"])==set(ordinary["opening"]) and "extend_compiler" not in extended["opening"]
            assert all(ordinary["opening"][k]!=extended["opening"][k] for k in ("pipeline_id","attempt_id","root_id"))
            for bad in (False,0,1,None,"true"):
                reject(dict(extended,extend_compiler=bad),"explicit true")
            reject({k:v for k,v in extended.items() if k!="extend_compiler"},"opening identity differs")
            reject(dict(ordinary,extend_compiler=True),"opening identity differs")
            print("AGGREGATE_PR50_PR72_ACTUAL_INSTALLED_PLAN_PASS",flush=True)
            for plan,extend in ((ordinary,False),(extended,True)):
                raw=a.canonical(plan);p=protected/(a.digest(raw)+".plan.json")
                p.write_bytes(raw);p.chmod(0o444)
                try:auth.producer(journal,s,["build",info["target"],"alpha","--shared-open-plan",str(p)],
                    capture=True,extend_compiler=not extend)
                except subprocess.CalledProcessError as exc:
                    assert b"adopted shared opening requires exact prospective plan" in exc.stderr,exc.stderr
                else:raise AssertionError("mismatched build policy reached execution")
                assert not (Path(s["state_path"])/"image-build/pipelines"/plan["opening"]["pipeline_id"]).exists()
                if extend:extended_path=p
            child("resume-fixture",work,protected,extended_path)
            before=(Path(s["state_path"])/"image-build/pipelines"/extended["opening"]["pipeline_id"]/"pipeline.json").read_bytes()
            try:auth.producer(journal,s,["resume",extended["opening"]["pipeline_id"]],capture=True,extend_compiler=False)
            except subprocess.CalledProcessError as exc:
                assert b"pipeline execution policy changed" in exc.stderr,exc.stderr
            else:raise AssertionError("mismatched resume policy reached execution")
            assert (Path(s["state_path"])/"image-build/pipelines"/extended["opening"]["pipeline_id"]/"pipeline.json").read_bytes()==before
            assert not (work/"absent-controller.sock").exists()
            print("AGGREGATE_PR50_PR72_POLICY_MISMATCH_NO_EXECUTION_PASS",flush=True)
        for op in ("plan-shared","build","resume"):
            out=subprocess.check_output([sys.executable,"-I","-B","-m","zog.host_deploy.compiler_adoption_authority",op,"--help"],text=True)
            assert "--extend-compiler" in out
        print("AGGREGATE_PR72_INSTALLED_CLI_FLAG_PASS",flush=True)
    finally:
        shutil.rmtree(work);shutil.rmtree(protected)

    # Independent trusted scenario: actual installed CLI, original canonical
    # records with explicitly missing historical descriptors, and protected
    # approval/receipt. Neither installation identity nor grant is inherited
    # from the strict case.
    trusted_work=Path(tempfile.mkdtemp(prefix="compiler-trusted-fixture-",dir=home))
    os.chown(trusted_work,uid,gid)
    trusted_protected=root/"trusted-extension-authority"
    trusted_protected.mkdir(mode=0o755)
    try:
        child("fixture-trusted",trusted_work,trusted_protected,tests,pytest_site)
        info=json.loads((trusted_work/"fixture.json").read_bytes())
        s=info["selector"]
        approval=info["approval"]
        subject=approval["subject"]
        assert subject["trusted_historical"] is True and subject["historical_omissions"]
        assert info["receipt"]["approval"]==approval
        auth=a.Authority(trusted_protected)
        journal=dict(decision=dict(
            interpreter=dict(path=sys.executable,sha256=e.sha(Path(sys.executable).read_bytes())),
            owner_selection=info["owner_selection"],approval=approval),
            receipt=identity(info["receipt"]))
        with auth.locked():
            result=auth.producer(journal,s,["plan-shared",info["target"],"alpha"],
                                 capture=True,extend_compiler=True)
            plan=json.loads(result.stdout)
            assert auth.check_plan(journal,s,a.canonical(plan))==plan
            assert plan["compiler_lineage"]["provenance_root"]==subject["provenance_root"]
            assert plan["compiler_lineage"]["manifest_sha256"]==subject["manifest_sha256"]
            for field in ("provenance_root","manifest_sha256"):
                bad=json.loads(json.dumps(journal))
                bad["decision"]["approval"]["subject"][field]="0"*64
                try:auth.check_plan(bad,s,a.canonical(plan))
                except a.AuthorityError as exc:assert "lineage differs" in str(exc)
                else:raise AssertionError("historical "+field+" substitution admitted")
            assert not (Path(s["state_path"])/"image-build/pipelines"/plan["opening"]["pipeline_id"]).exists()
            print("AGGREGATE_INSTALLED_TRUSTED_PR72_LINEAGE_NO_GRANT_PASS",flush=True)
    finally:
        shutil.rmtree(trusted_work)
        shutil.rmtree(trusted_protected)

    # PR56 filesystem-only mode has NO inherited canonical record store.
    # Execute the separately selected schema-2 plan through the installed
    # Host-deploy authority (not merely the Image-build fixture assertions).
    baseline_work=Path(tempfile.mkdtemp(prefix="compiler-baseline-fixture-",dir=home))
    os.chown(baseline_work,uid,gid)
    baseline_protected=root/"filesystem-baseline-authority"
    baseline_protected.mkdir(mode=0o755)
    try:
        child("fixture-filesystem",baseline_work,baseline_protected,tests,pytest_site)
        info=json.loads((baseline_work/"fixture.json").read_bytes())
        s=info["selector"];approval=info["approval"];receipt=info["receipt"]
        subject=approval["subject"]
        assert subject["mode"]=="filesystem-only"
        assert "provenance_root" not in subject and "graph_sha256" not in subject
        assert subject["baseline"]["historical_production"]=="unverified"
        assert receipt["approval"]==approval
        auth=a.Authority(baseline_protected)
        journal=dict(decision=dict(
            interpreter=dict(path=sys.executable,sha256=e.sha(Path(sys.executable).read_bytes())),
            owner_selection=info["owner_selection"],approval=approval),
            receipt=identity(receipt))
        with auth.locked():
            result=auth.producer(journal,s,["plan-shared",info["target"],"alpha"],
                                 capture=True,extend_compiler=True)
            plan=json.loads(result.stdout)
            lineage=plan["compiler_lineage"]
            assert lineage["schema"]==2 and lineage["baseline_id"]==subject["baseline_id"]
            assert lineage["manifest_sha256"]==subject["manifest_sha256"]
            assert plan["extend_compiler"] is True
            assert auth.check_plan(journal,s,a.canonical(plan))==plan
            no_extension=dict(plan);no_extension.pop("extend_compiler")
            try:auth.check_plan(journal,s,a.canonical(no_extension))
            except a.AuthorityError:pass
            else:raise AssertionError("filesystem-only opening without additive extension admitted")
            legacy=json.loads(json.dumps(plan))
            legacy["compiler_lineage"].pop("baseline_id")
            legacy["compiler_lineage"].update(schema=1,provenance_root="0"*64)
            try:auth.check_plan(journal,s,a.canonical(legacy))
            except a.AuthorityError:pass
            else:raise AssertionError("unreviewed legacy provenance root admitted for baseline")
            for field in ("baseline_id","manifest_sha256"):
                tampered=json.loads(json.dumps(plan))
                tampered["compiler_lineage"][field]="0"*64
                try:auth.check_plan(journal,s,a.canonical(tampered))
                except a.AuthorityError:pass
                else:raise AssertionError("schema-2 "+field+" substitution admitted")
            altered=json.loads(json.dumps(journal))
            altered["decision"]["approval"]["subject"]["baseline"]["source_generation"]="0"*64
            try:auth.check_plan(altered,s,a.canonical(plan))
            except a.AuthorityError:pass
            else:raise AssertionError("changed source baseline descriptor admitted")
            assert not (Path(s["state_path"])/"image-build/pipelines"/plan["opening"]["pipeline_id"]).exists()
            assert not (baseline_work/"absent-controller.sock").exists()
            print("AGGREGATE_INSTALLED_FILESYSTEM_BASELINE_PR73_SCHEMA2_PLAN_PASS",flush=True)
    finally:
        shutil.rmtree(baseline_work)
        shutil.rmtree(baseline_protected)


def publish_descendant(root, capture, uid, gid):
    """Protected publication of actual PR60 post-pruning E -> F plan, disposable CI.

    The producer's real compilation, receipt and Store are unmodified.
    Fixture selection/native freshness are not claims of live admission.
    Actual lock, protected file custody, journal, selector byte readback,
    nonroot receipt readback, plan checking, publication and readback run.
    """
    assert os.geteuid()==0 and os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    assert Path(a.__file__).resolve().is_relative_to(Path(sys.prefix))
    info=json.loads(capture.read_bytes())
    plan,receipt=info["plan"],info["receipt"]
    approval=receipt["approval"]
    lineage=plan["compiler_lineage"]
    assert lineage["schema"]==2 and len(lineage["local_roots"])==4
    assert approval["subject"]["mode"]=="filesystem-only"
    assert plan["opening"]["compiler_generation"]==info["compiler_generation"]!=approval["subject"]["generation"]
    protected=root/"canonical-descendant-authority"
    protected.mkdir(mode=0o755)
    auth=a.Authority(protected)
    # Real native installation/peer freshness and source selector validation
    # are external observations; provide explicitly synthetic configuration
    # for this isolated authority. The actual receipt is read as owner.
    decision=dict(approval=approval,provenance_config={"fixture_only":True},
                  controller_config={"fixture_only":True},
                  interpreter=dict(path=sys.executable,sha256=e.sha(Path(sys.executable).read_bytes())),
                  owner_selection=dict(project_owner=[uid,gid]))
    selector=dict(phase="current",selection=dict(generation=approval["subject"]["generation"],
                  approval_id=receipt["approval_id"]),state_path=info["state_path"])
    for key in ("approval","provenance_config","controller_config"):
        raw=a.canonical(decision[key])
        path=protected/(key+".json")
        auth.write(path,raw,immutable=True)
        selector[key]=dict(path=str(path),sha256=a.digest(raw))
    journal=dict(schema=1,phase="current",decision_sha256=a.identity(decision),
                 decision=decision,receipt=a.identity(receipt))
    auth.write(auth.current,a.canonical(selector))
    auth.write(auth.state,a.canonical(journal),mode=0o600)
    from unittest.mock import patch
    def fixture_selector(chosen,phase):
        assert chosen==decision and phase=="current"
        return selector
    def fixture_freshness(chosen,selected,operation):
        assert chosen==journal and selected==selector and operation=="opening"
    raw=a.canonical(plan)
    expected=a.digest(raw)
    source=protected/"selected-plan.json"
    auth.write(source,raw,immutable=True)
    with patch.object(auth,"selector",fixture_selector),patch.object(auth,"freshness",fixture_freshness):
        published=Path(auth.publish_plan(source,expected))
        assert published==protected/(expected+".plan.json")
        assert a.protected(published)==raw
        st=published.stat()
        assert (st.st_uid,st.st_gid,st.st_mode & 0o777,st.st_nlink)==(0,0,0o444,1)
        with auth.opening_admission(expected) as opening:
            assert opening==plan["opening"]
        assert auth.publish_plan(source,expected)==str(published)
        wrong=json.loads(raw)
        wrong["compiler_lineage"]["local_roots"]=[lineage["local_roots"][0][7:],*lineage["local_roots"][1:]]
        wrong_raw=a.canonical(wrong)
        wrong_source=protected/"wrong-plan.json"
        auth.write(wrong_source,wrong_raw,immutable=True)
        try:auth.publish_plan(wrong_source,a.digest(wrong_raw))
        except a.AuthorityError as exc:
            assert "opening baseline subject or extension differs" in str(exc),exc
        else:raise AssertionError("bare local record digest accepted")
        assert not (protected/(a.digest(wrong_raw)+".plan.json")).exists()
    assert list(protected.glob("*.plan.json"))==[published]
    print("AGGREGATE_INSTALLED_CANONICAL_DESCENDANT_PROTECTED_PLAN_PASS",
          expected,lineage["local_roots"],flush=True)


if __name__=="__main__":
    if sys.argv[1]=="fixture":fixture(*map(Path,sys.argv[2:6]))
    elif sys.argv[1]=="fixture-trusted":fixture(*map(Path,sys.argv[2:6]),trusted_historical=True)
    elif sys.argv[1]=="fixture-filesystem":fixture(*map(Path,sys.argv[2:6]),filesystem_only=True)
    elif sys.argv[1]=="resume-fixture":resume_fixture(*map(Path,sys.argv[2:5]))
    elif sys.argv[1]=="publish-descendant":publish_descendant(Path(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]),int(sys.argv[5]))
    else:main()
