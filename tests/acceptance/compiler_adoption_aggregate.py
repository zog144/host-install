"""Actual aggregate wheel installation/RECORD readback on disposable CI VM.
No hosted capability override. No service activation, grant or native claim.
"""
import hashlib
import json
import os
import pwd
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from zog.host_install import compiler_installation_evidence as e


def main():
    assert os.geteuid()==0
    assert os.environ.get("GITHUB_ACTIONS")=="true"
    assert os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    bundle=Path(sys.argv[1]).resolve()
    root=Path(tempfile.mkdtemp(prefix="zog-adoption-aggregate-",dir="/var/lib"))
    root.chmod(0o755)
    try:
        # Runner installs only the exact newly built wheelhouse; no component
        # development wheels or source overlays on runtime sys.path.
        wheelhouse=root/"wheels";wheelhouse.mkdir()
        for p in (bundle/"wheels").glob("*.whl"):shutil.copyfile(p,wheelhouse/p.name)
        prefix=root/"venv"
        subprocess.run(["/usr/bin/python3.12","-I","-B","-m","venv","--copies","--without-pip",prefix],check=True)
        link=prefix/"lib64"
        if link.is_symlink():
            assert os.readlink(link)=="lib";link.unlink()
        # pip from CI build interpreter only, not part of native evidence.
        subprocess.run([sys.executable,"-I","-B","-m","pip","--python",prefix/"bin/python",
                        "--isolated","install","--no-index","--no-compile",*sorted(wheelhouse.glob("*.whl"))],check=True)
        site=prefix/"lib/python3.12/site-packages"
        refs=[dict(path=str(p),sha256=hashlib.sha256(p.read_bytes()).hexdigest()) for p in sorted(wheelhouse.glob("*.whl"))]
        measured=e.inventory([prefix])
        result=e.wheel_closure(prefix,site,refs,measured,e.platform_site(prefix,site))
        receipt=json.loads((bundle/"aggregate-source-receipt.json").read_bytes())
        assert next(v["wheel"]["sha256"] for k,v in result.items() if k.startswith("zog-"))==receipt["aggregate_wheel"]
        assert subprocess.check_output([prefix/"bin/python","-I","-B","-m","pip","--isolated","check"],text=True).strip()=="No broken requirements found."
        script=r"""
import importlib.metadata as md, json,sys
from pathlib import Path
from zog.image_build import portable_authority
from zog.host_install import compiler_installation_evidence
from zog.host_deploy import compiler_adoption_authority
from zog.box_control.shared_builds import CLIENT_COMPLETE
from zog.root_control import shared_compilation
from zog.root_control.shared_compilation import LIVE_ACTIVATION
from zog.root_control.systemd import SystemdBackendError
from zog.root_control.shared_execution import CAPABILITY_COMPLETE
d=md.distribution('zog')
assert CLIENT_COMPLETE and not LIVE_ACTIVATION and not CAPABILITY_COMPLETE
eps={e.name:e.value for e in d.entry_points if e.group=='console_scripts'}
assert eps['host-install-compiler-installation-inspect']=='zog.host_install.compiler_installation_evidence:main'
assert eps['root-control']=='zog.root_control.daemon:main'
assert eps['image-build']=='zog.image_build.__main__:main'
assert eps['host-deploy-compiler-adoption-authority']=='zog.host_deploy.compiler_adoption_authority:main'
assert 'host-install-compiler-verify-current' not in eps
import importlib.util
assert importlib.util.find_spec('zog.host_install.compiler_current_verifier') is None
assert all(Path(m.__file__).is_relative_to(Path(sys.prefix)) for m in (portable_authority,compiler_installation_evidence,compiler_adoption_authority))
# Confirm the corrected predicate in the actual installed aggregate, not
# the companion source checkout. Root69's separate installed-pair opening
# regressions cover snapshot/mount/inode verification and integration.
assert Path(shared_compilation.__file__).resolve().is_relative_to(Path(sys.prefix))
def refused(row, initial):
    try: shared_compilation.reserved(row, initial=initial)
    except SystemdBackendError as exc: assert str(exc)=="reserved image-build mount path",exc
    else: raise AssertionError("reserved image-build row accepted")
for name in ("image-build","image-build/source","image-build/output"):
    row=dict(path=name,kind="directory",mode=0o755)
    assert shared_compilation.reserved(row,initial=True)
    refused(row,False)
    refused(dict(row,kind="symlink"),True)
refused(dict(path="image-build/source/foreign",kind="directory",mode=0o755),True)
print(json.dumps(dict(distribution=d.version,capability='client-capable',installed=True,source_override=False)))
"""
        print(subprocess.check_output([prefix/"bin/python","-I","-B","-c",script],text=True).strip())
        print("AGGREGATE_INSTALLED_RECORD_PASS",len(result),sum(r["members"] for r in result.values()),len(measured))
        # Real nonroot selected producer can read protected aggregate and
        # import exact installed CLI. No capability override, no RPC.
        runner=pwd.getpwnam("runner")
        child=subprocess.run([prefix/"bin/python","-I","-B","-c",script],
                             user=runner.pw_uid,group=runner.pw_gid,extra_groups=[],
                             env=e.ENV,cwd="/",check=True,text=True,stdout=subprocess.PIPE)
        assert json.loads(child.stdout)["capability"]=="client-capable"
        # Exercise the production runtime observer on this actual disposable
        # installation, including the system interpreter/stdlib and ELF
        # dependency closure. Fixture preparation selects the known hosted
        # OS bytes; this is NOT a target-independent native approval.
        paths=json.loads(subprocess.check_output([prefix/"bin/python","-I","-B","-c",
            "import json,sys,sysconfig;from pathlib import Path;print(json.dumps(dict(stdlib=str(Path(sysconfig.get_path('stdlib')).resolve()),base=str(Path(sys._base_executable).resolve()))))"],text=True))
        stdlib=Path(paths["stdlib"])
        aliases={};native_files={paths["base"]}
        for folder,dirs,names in os.walk(stdlib,followlinks=False):
            for name in dirs:
                assert not (Path(folder)/name).is_symlink(),"unsupported fixture stdlib directory alias"
            for name in names:
                file=Path(folder)/name
                if file.is_symlink():
                    target=file.resolve(strict=True)
                    aliases[str(file)]=dict(link=os.readlink(file),target=str(target))
                    if not target.is_relative_to(stdlib):native_files.add(str(target))
        initial=e.inventory([prefix,stdlib],sorted(native_files),aliases)
        # Resolve actual ELF dependency paths of this selected fixture's
        # installed interpreter, wheel native modules and OS stdlib.
        queue=[name for name,row in initial.items() if "link_target" not in row]
        seen=set()
        while queue:
            name=queue.pop()
            if name in seen:continue
            seen.add(name)
            with open(name,"rb") as stream:
                if stream.read(4)!=b"\x7fELF":continue
            hdr=e.command(["/usr/bin/readelf","-lW",name])
            loader=re.findall(r"Requesting program interpreter: ([^\]]+)",hdr)
            dynamic=e.command(["/usr/bin/readelf","-dW",name])
            deps=e.command(["/usr/bin/ldd",name]) if loader or "(NEEDED)" in dynamic else ""
            assert "not found" not in deps
            links=list(loader)
            for line in deps.splitlines():
                m=re.search(r"(?:=>\s*)?(/[^\s]+)\s+\(0x",line)
                if m:links.append(m[1])
            for alias in links:
                target=str(Path(alias).resolve(strict=True))
                if target not in initial and target not in native_files:
                    native_files.add(target);queue.append(target)
        all_files=e.inventory([prefix,stdlib],sorted(native_files),aliases)
        expected=root/"expected-inventory.json"
        expected.write_bytes(e.canonical({name:{k:row[k] for k in ("sha256","size","mode")} for name,row in all_files.items()}))
        def ref(path):return dict(path=str(path),sha256=e.sha(path.read_bytes()))
        receipt_path=root/"aggregate-source-receipt.json"
        shutil.copyfile(bundle/"aggregate-source-receipt.json",receipt_path)
        cfg=dict(prefix=str(prefix),interpreter=str(prefix/"bin/python"),site=str(site),wheels=refs,
            inventory=ref(expected),native_roots=[str(stdlib)],native_files=sorted(native_files),native_aliases=aliases,
            manifest=ref(site/"zog/_release_manifest.json"),sources=receipt["sources"],source_receipt=ref(receipt_path),
            launcher=str(prefix/"bin/root-control"))
        request=root/"inventory-request.json"
        request.write_bytes(e.canonical(dict(schema=1,kind="zog-compiler-runtime-inventory-request-v1",
            owner_selection={"project_path":runner.pw_dir+"/compiler-fixture"},
            runtime={k:cfg[k] for k in ("prefix","interpreter","site","wheels","native_roots","native_files","native_aliases")})))
        proposal=e.inventory_candidate(ref(request),root/"inventory-candidate")
        assert proposal["status"]=="candidate-not-approved"
        assert proposal["inventory"]["sha256"]==cfg["inventory"]["sha256"]
        cfg["inventory"]=proposal["inventory"]
        report=e.runtime(cfg,{"project_path":runner.pw_dir+"/compiler-fixture"},
            {"project_owner":{"uid":runner.pw_uid,"gid":runner.pw_gid,"supplementary":[]}})
        assert report["capability"]=="client-capable" and report["producer_import"]=="observed-under-selected-uid-gid"
        print("AGGREGATE_COMPLETE_RUNTIME_PASS",len(report["inventory"]),len(report["elf"]),len(aliases))
        # Actual installed RootControlDaemon with fixed enabled configuration
        # in disposable CI only, no manager service activation or grant.
        sock=root/"read-only-probe.sock"
        fixed=[Path("/etc/zog/shared-execution.json"),Path("/usr/libexec/zog/journal-wait"),
               Path("/var/lib/zog/shared-build-resources"),Path("/var/lib/zog/shared-build-approvals"),
               Path("/run/zog-journal-broker"),Path("/var/lib/zog/journal-barriers"),
               Path("/etc/zog/compiler-adoption"),Path("/usr/libexec/zog/compiler-installation-verify-current")]
        assert all(not p.exists() and not p.is_symlink() for p in fixed),"fixture collides with preexisting installation"
        fixed[0].parent.mkdir(parents=True,exist_ok=True)
        fixed[1].parent.mkdir(parents=True,exist_ok=True)
        fixed[0].write_bytes(e.canonical({"schema":"zog-shared-startup-v1","mode":"enabled"}));fixed[0].chmod(0o600)
        shutil.copyfile(bundle/"journal-wait",fixed[1]);fixed[1].chmod(0o555)
        for p in fixed[2:4]:p.mkdir(parents=True,mode=0o700)
        source=site/"zog/root_control/native/journal-wait.c"
        receipt=json.loads((bundle/"journal-build-receipt.json").read_bytes())
        assert receipt["source_sha256"]==e.sha(source.read_bytes()) and receipt["executable_sha256"]==e.sha(fixed[1].read_bytes())
        assert "INTERP" not in e.command(["/usr/bin/readelf","-lW",fixed[1]])
        daemon=subprocess.Popen([prefix/"bin/python","-I","-B","-m","zog.root_control.daemon"],
            env=dict(e.ENV,ROOT_CONTROL_SOCKET=str(sock),ROOT_CONTROL_SOCKET_GID=str(runner.pw_gid),ROOT_CONTROL_JOURNAL_BARRIER="1"),
            cwd="/",stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=None)
        try:
            deadline=time.monotonic()+10
            while not sock.exists():
                assert daemon.poll() is None and time.monotonic()<deadline
                time.sleep(.05)
            observed=e.probe_peer(str(prefix/"bin/python"),sock,daemon.pid,(runner.pw_uid,runner.pw_gid),[])
            assert observed["transport_only"] and observed["peer"]==[runner.pw_uid,runner.pw_gid]
            print("AGGREGATE_KERNEL_TRANSPORT_PEER_PASS",observed["peer"])
            mode=e.probe_shared_mode(str(prefix/"bin/python"),sock,daemon.pid,(runner.pw_uid,runner.pw_gid),runner.pw_dir+"/compiler-fixture")
            assert mode==dict(mode="enabled-dispatch-observed",grant_authorized=False)
            print("AGGREGATE_ACTUAL_ENABLED_MODE_PASS")
            # Actual enabled startup must refuse capabilities until separately
            # selected Project/peer opening grant exists. No grant is made.
            code=r"""import json,socket,sys,time
from zog.box_control.root_protocol import encode,decode
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
    s.connect(sys.argv[1]);s.sendall(encode(dict(operation='shared_compilation_capabilities',project_root=sys.argv[2],shared_contract='zog-shared-compilation-v1')))
    r=decode(s,deadline=time.monotonic()+5)
    assert r['ok'] is False and 'no selected shared Project/peer grant' in r['error'],r
print('AGGREGATE_ENABLED_CONFIG_NO_GRANT_REFUSED')
"""
            print(subprocess.check_output([prefix/"bin/python","-I","-B","-c",code,str(sock),runner.pw_dir+"/compiler-fixture"],
                 user=runner.pw_uid,group=runner.pw_gid,extra_groups=[],env=e.ENV,cwd="/",text=True).strip())
            # Original PR65 helper runs in the guest, not on the host.
            # Reproduce the exact two read-only bind destinations in a
            # private mount namespace and chroot; no host /run/zog-journal
            # alias or changed helper path. Unknown token must fail closed.
            assert Path("/run/zog-journal-broker/socket").is_socket()
            guest=root/"guest"
            (guest/"run/zog-journal").mkdir(parents=True)
            # Existing target for the nested read-only file bind in this
            # disposable broker directory, never on the actual Host.
            (fixed[4]/"wait").touch()
            mount_script=r"""
mount --bind "$1" "$2/run/zog-journal"
mount -o remount,bind,ro "$2/run/zog-journal"
mount --bind "$3" "$2/run/zog-journal/wait"
mount -o remount,bind,ro "$2/run/zog-journal/wait"
exec /usr/sbin/chroot --userspec="$4:$5" --groups="" "$2" /run/zog-journal/wait "$6"
"""
            helper=subprocess.run(["/usr/bin/strace","-f","-e","trace=connect","/usr/bin/unshare",
                 "--mount","--propagation","private","/bin/sh","-eu","-c",mount_script,"sh",
                 str(fixed[4]),str(guest),str(fixed[1]),str(runner.pw_uid),str(runner.pw_gid),"0"*64],
                 env=e.ENV,cwd="/",stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=15)
            assert helper.returncode==75 and '/run/zog-journal/socket' in helper.stderr and '= 0' in helper.stderr,helper.stderr
            print("AGGREGATE_STATIC_HELPER_GUEST_BROKER_REFUSAL_PASS")

        finally:
            daemon.terminate();daemon.wait(timeout=10)
            if sock.exists():sock.unlink()
            for p in fixed[:6]:
                if p.is_dir():shutil.rmtree(p)
                elif p.exists():p.unlink()
        # Exercise the actual PR71 direct verifier with a separately installed
        # observer of the same independently selected wheel bytes. No bridge,
        # no mocked PASS. The expired fence must refuse under the real lease.
        # The actual 252/identity/STATE acceptance remains native Work.
        fixed[6].mkdir(mode=0o755)
        try:
            observer=root/"observer"
            subprocess.run(["/usr/bin/python3.12","-I","-B","-m","venv","--copies","--without-pip",observer],check=True)
            if (observer/"lib64").is_symlink():
                assert os.readlink(observer/"lib64")=="lib";(observer/"lib64").unlink()
            subprocess.run([sys.executable,"-I","-B","-m","pip","--python",observer/"bin/python",
                        "--isolated","install","--no-index","--no-compile",*sorted(wheelhouse.glob("*.whl"))],check=True)
            observer_module=observer/"lib/python3.12/site-packages/zog/host_install/compiler_installation_evidence.py"
            assert observer_module.read_bytes()==(site/"zog/host_install/compiler_installation_evidence.py").read_bytes()
            verifier=dict(interpreter=ref(observer/"bin/python"),module=ref(observer_module))
            code=r"""
import json,os,sys,time,platform
from pathlib import Path
from zog.host_install import compiler_installation_evidence as e
from zog.host_deploy import compiler_adoption_authority as a
root=Path(sys.argv[1]);cfg=json.loads(sys.argv[2]);uid,gid=map(int,sys.argv[3:5]);home=Path(sys.argv[5])
verifier=json.loads(sys.argv[6])
assert verifier['interpreter']['path']!=sys.executable
project=home/'compiler-fixture'
assert not project.exists()
project.mkdir();os.chown(project,uid,gid)
(project/'package').mkdir();os.chown(project/'package',uid,gid)
(project/'state').mkdir();os.chown(project/'state',uid,gid)
def put(p,value,mode=0o400):
    p.write_bytes(e.canonical(value));p.chmod(mode)
    return dict(path=str(p),sha256=e.sha(p.read_bytes()))
try:
    owner=dict(project_path=str(project),state_path=str(project/'state'),project_owner=[uid,gid],controller_peer=[uid,gid],
        state_backing=dict(backend='root-directory',filesystem_uuid='fixture',partition_uuid='fixture',device_identity='fixture',mount_path='/',mount_root='/'))
    prov=dict(host_id='fixture-host',project_id='fixture-project')
    ctrl=dict(project_root=str(project),socket_path='/run/zog/root-control.sock',
        startup_timeout_seconds=10,execution_timeout_seconds=10,termination_grace_seconds=5,wait_timeout_seconds=1,
        transport_timeout_seconds=10,resource_limits={'thread-count-maximum':32,'memory-maximum-bytes':1073741824})
    configs=dict(provenance=put(root/'provenance.json',prov,0o444),controller=put(root/'controller.json',ctrl,0o444))
    fence=put(root/'expired-fence.json',dict(schema=1,kind='zog-compiler-observation-fence-v1',host_id='fixture-host',
        project_id='fixture-project',boot_id=e.boot(),expires_at=0,authority='disposable refusal fixture',writer_exclusion=True))
    selection=dict(schema=1,kind=e.SELECTION,host_id='fixture-host',project_id='fixture-project',installation_id='fixture-install',
        owner_selection=owner,runtime=cfg,services={'socket':ctrl['socket_path']},journal={},identity={},configs=configs,
        fence=fence,epoch='a'*32,current_installation=str(a.ROOT/'current-installation.json'))
    selected=put(root/'installation-selection.json',selection)
    auth=a.Authority()
    pointer=auth.select_installation(selected['path'],selected['sha256'])
    assert pointer['selection_sha256']==selected['sha256']
    assert e.current_installation(selection,selected['sha256'])['path']==str(auth.current_installation)
    # Prove the actual PR50 configured runner reads this exact controller path
    # under the real nonroot primary identities, with no RPC or build.
    configured=e.configured_runner_observation(selection,{'uid':uid,'gid':gid})
    assert configured['state']==owner['state_path'] and configured['peer']==[uid,gid]
    print('AGGREGATE_PR50_CONFIGURED_RUNNER_PASS')
    evidence=root/'bridge-evidence';evidence.mkdir(mode=0o755)
    reports={}
    for role in e.ROLES:
        r=put(evidence/(role+'.json'),e.report_body(role,{'fixture_only':True},selection,selected['sha256'],e.boot()))
        reports[role]=dict(r,size=Path(r['path']).stat().st_size)
    record=put(root/'fixture-record.json',{'fixture_only':True})
    record=dict(record,record_id='fixture-record',host_identity_reference=str(root/'fixture-record.json'),host_public_fingerprint='3'*64,state_identity_reference=str(root/'fixture-record.json'))
    backing={key:e.backing(owner[key+'_path'])[0] for key in ('project','state')}
    summary=put(evidence/'summary.json',dict(schema=1,kind=e.KIND,host_id=selection['host_id'],installation_id=selection['installation_id'],
        project_id=selection['project_id'],purpose='ordinary-compiler-input',observed_at=int(time.time()),boot_id=e.boot(),
        architecture=platform.machine(),selection_sha256=selected['sha256'],owner_selection=owner,installation_record=record,
        backing=backing,reports=reports,result='observed-matches-selected-installation',execution_authorized=False,
        grant_authorized=False,native_compiler_accepted=False),0o444)
    desc=dict(identity=selection['installation_id'],evidence_path=summary['path'],evidence_sha256=summary['sha256'])
    subject=dict(generation='1'*64,source_scope=['source','project'],transfer_id='2'*64,
        destination_scope=[selection['host_id'],selection['project_id']],destination_owner=[uid,gid],controller_peer=[uid,gid],
        installation=desc,purpose='ordinary-compiler-input',consumption_policy='development',backing=backing)
    approval=dict(schema=1,kind='portable-generation-adoption-approval-v1',authority='disposable refusal fixture',subject=subject)
    decision=dict(schema=1,kind='zog-compiler-adoption-owner-decision-v1',source_scope=subject['source_scope'],transfer_id=subject['transfer_id'],
        destination_scope=subject['destination_scope'],owner_selection=owner,generation=subject['generation'],
        installation_selection=selected,approval_id=a.identity(approval),approval=approval,
        provenance_config=prov,controller_config=ctrl,installation=desc,package_dir=str(project/'package'),
        interpreter=dict(path=sys.executable,sha256=e.sha(Path(sys.executable).read_bytes())),
        verifier=verifier,fence_reference=fence['path'])
    d=put(root/'decision.json',decision)
    auth=a.Authority()
    pending=auth.prepare(d['path'],d['sha256'])
    with auth.locked():
        journal=auth.journal()
        auth.client_gate(journal)
        from subprocess import CalledProcessError
        try:auth.freshness(journal,pending,'adopt')
        except CalledProcessError as exc:
            assert exc.returncode==2 and not exc.stdout and b'external observation fence missing or expired' in exc.stderr,exc.stderr
        else:raise AssertionError('expired fence admitted')
    assert auth.journal()['phase']=='pending'
    assert a.parse(a.protected(a.ROOT/'current.json'))==pending
    assert pending['provenance_config']==configs['provenance'] and pending['controller_config']==configs['controller']
    # Actual nonroot PR50 CurrentSelection checks the publisher's exact
    # selector/config paths and digest. Synthetic subject is not adoption.
    readback=r'''import sys
from zog.image_build.portable_authority import CurrentSelection
s=CurrentSelection(sys.argv[1],state=sys.argv[2],package_dir=sys.argv[3],
    provenance_path=sys.argv[4],controller_path=sys.argv[5])
assert s.recheck(phase='pending')['approval_id']==sys.argv[6]
print('AGGREGATE_PR50_PROTECTED_SELECTOR_PASS')
'''
    import subprocess
    print(subprocess.check_output([sys.executable,'-I','-B','-c',readback,str(auth.current),owner['state_path'],
        str(project/'package'),configs['provenance']['path'],configs['controller']['path'],decision['approval_id']],
        user=uid,group=gid,extra_groups=[],env=a.ENV,cwd='/',text=True).strip())
    auth.invalidate()
    assert not auth.current.exists() and not auth.current_installation.exists()
    print('AGGREGATE_ACTUAL_PUBLISHER_DIRECT_VERIFIER_HOLD_PASS')
finally:
    import shutil
    shutil.rmtree(project)
"""
            print(subprocess.check_output([prefix/"bin/python","-I","-B","-c",code,str(root),json.dumps(cfg),
                 str(runner.pw_uid),str(runner.pw_gid),runner.pw_dir,json.dumps(verifier)],env=e.ENV,cwd="/",text=True).strip())
        finally:
            shutil.rmtree(fixed[6])
            if fixed[7].exists():fixed[7].unlink()
        # Actual installed CLI, no source import or mocked sys.flags.
        diagnostic_native=root/"diagnostic-native"
        diagnostic_native.write_bytes(b"native fixture")
        diagnostic_native.chmod(0o666)
        diagnostic_request=root/"diagnostic-request.json"
        request=dict(schema=1,kind="zog-compiler-runtime-inventory-request-v1",
            owner_selection={"project_path":str(root/"diagnostic-project")},
            runtime=dict(prefix=str(prefix),interpreter=str(prefix/"bin/python"),
                site=str(site),wheels=refs,native_roots=[],native_files=[str(diagnostic_native)],
                native_aliases={}))
        diagnostic_dest=root/"diagnostic-candidate"
        def diagnostic_run():
            body=e.canonical(request)
            diagnostic_request.write_bytes(body)
            diagnostic_request.chmod(0o400)
            return subprocess.run([prefix/"bin/python","-I","-B","-m",
                "zog.host_install.compiler_installation_evidence",
                "--selection",str(diagnostic_request),"--expected-selection-sha256",e.sha(body),
                "inventory-candidate","--report-dir",str(diagnostic_dest)],
                env=e.ENV,cwd="/",capture_output=True,text=True,timeout=120)
        result=diagnostic_run()
        assert result.returncode==2 and not result.stdout and not diagnostic_dest.exists(),result
        lines=result.stderr.splitlines()
        assert lines[0]=="HOLD: unprotected installation evidence path",result.stderr
        detail=json.loads(lines[1].removeprefix("DETAIL: "))
        assert detail["operation"]=="inventory-candidate" and detail["stage"]=="file-measurement"
        assert detail["affected"]==str(diagnostic_native)
        diagnostic_native.chmod(0o644)
        result=diagnostic_run()
        assert result.returncode==0 and not result.stderr,result
        candidate=json.loads(result.stdout)
        assert candidate==dict(status="candidate-not-approved",execution_authorized=False,
            inventory=dict(path=str(diagnostic_dest/"inventory.json"),
                           sha256=e.sha((diagnostic_dest/"inventory.json").read_bytes())))
        print("AGGREGATE_INSTALLED_INVENTORY_DIAGNOSTICS_PASS",flush=True)
        # Exercise exact PR50 descriptor consumption using a protected
        # synthetic summary; no installation or adoption authority implied.
        p=root/"evidence";p.mkdir(mode=0o755)
        report_paths={}
        for role in e.ROLES:
            body=e.canonical({"role":role,"fixture_only":True})
            member=p/(role+".json");member.write_bytes(body);member.chmod(0o400)
            report_paths[role]=dict(path=str(member),sha256=e.sha(body),size=len(body))
        s=p/"summary.json"
        data=e.canonical(dict(host_id="fixture-host",installation_id="fixture-install"))
        s.write_bytes(data);s.chmod(0o444)
        descriptor=dict(identity="fixture-install",evidence_path=str(s),evidence_sha256=e.sha(data))
        check=r"""import json,sys
from zog.image_build.portable_adoption import _installation
from zog.image_build.portable_authority import protected_bytes
d=json.loads(sys.argv[1])
assert _installation(d,['fixture-host','fixture-project'])==d
assert json.loads(protected_bytes(d['evidence_path']))['installation_id']=='fixture-install'
try:protected_bytes(sys.argv[2])
except PermissionError:pass
else:raise AssertionError('nonroot accessed private report')
print('AGGREGATE_NONROOT_DESCRIPTOR_PASS')
"""
        print(subprocess.check_output([prefix/"bin/python","-I","-B","-c",check,json.dumps(descriptor),str(p/"runtime.json")],
                                      user=runner.pw_uid,group=runner.pw_gid,extra_groups=[],env=e.ENV,cwd="/",text=True).strip())
        # Run exact installed PR50/PR72 planning and negative policy checks
        # before the destructive fixture tamper test. Only source fixture
        # helpers/test dependencies are used to prepare synthetic custody.
        import importlib.util
        pytest_site=Path(importlib.util.find_spec("pytest").origin).parent.parent
        # Run the changed-path collect/verify regression with the actual
        # installed Host-install module and accepted companion tuple.
        # Kernel block/mount observations and unrelated probes are fixtures.
        storage_regression=r"""
import sys
from pathlib import Path
sys.path.append(sys.argv[1])
import pytest
from zog.host_install import compiler_installation_evidence as e
assert Path(e.__file__).resolve().is_relative_to(Path(sys.prefix))
status=pytest.main(['-c','/dev/null','-p','no:cacheprovider','-q','-s',
    sys.argv[2]+'::test_compatible_runtime_selected_storage_layout',
    sys.argv[2]+'::test_external_native_locale_mapping_closure'])
assert status==0, status
assert Path(e.__file__).resolve().is_relative_to(Path(sys.prefix))
print('AGGREGATE_COMPATIBLE_STORAGE_LAYOUT_PASS',flush=True)
"""
        subprocess.run([prefix/"bin/python","-I","-B","-c",storage_regression,pytest_site,
                        Path(__file__).resolve().parents[1]/"test_compiler_installation_evidence.py"],
                        env=dict(e.ENV,PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"),check=True,cwd="/",timeout=120)
        subprocess.run([prefix/"bin/python","-I","-B",Path(__file__).with_name("compiler_extension_installed.py"),
                        root,runner.pw_dir,str(runner.pw_uid),str(runner.pw_gid),
                        Path(__file__).resolve().parents[2]/"companions/image-build/tests",pytest_site],
                        env=dict(e.ENV,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted"),check=True,cwd="/")
        # Reuse exact PR61's search-only test with the actual installed
        # aggregate, not a source package or staged component wheel.
        subprocess.run([prefix/"bin/python","-I","-B",
                        Path(__file__).with_name("compiler_search_only_installed.py"),
                        Path(__file__).resolve().parents[2]/"companions/image-build/tests",pytest_site],
                        env=dict(e.ENV,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted",
                                 PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"),check=True,cwd="/",timeout=180)
        # Reuse PR60's extended actual GCC lineage, pruning and reapproval fixture
        # for strict, trusted-historical, and filesystem-only baseline modes.
        # This is the installed wheel under -I -B, never the source producer;
        # upstream pytest pythonpath injection is disabled.
        descendant_capture=root/"canonical-descendant-capture"
        descendant_capture.mkdir(mode=0o700)
        os.chown(descendant_capture,runner.pw_uid,runner.pw_gid)
        corrected=r"""
import contextlib,io,json,re,sys
from pathlib import Path
from unittest.mock import patch
sys.path.append(sys.argv[1])
sys.path.append(sys.argv[2])
import pytest
from zog.image_build import (ImageBuild,compiler_extension,generation_provenance,portable_adoption,
                             portable_retention,cleanup,__main__ as image_cli)
from zog.host_deploy import compiler_adoption_authority
from zog.build_record import model
modules=(compiler_extension,generation_provenance,portable_adoption,model,compiler_adoption_authority,
         portable_retention,cleanup,image_cli)
assert all(Path(m.__file__).resolve().is_relative_to(Path(sys.prefix)) for m in modules)
assert 'current_assembly' in __import__('inspect').signature(compiler_extension.local_records).parameters
# Observe E -> F from the upstream real-GCC fixture after physical
# pruning and fresh same-custody reapproval; never synthesize lineage.
original_plan=ImageBuild.plan_shared_open
capture=Path(sys.argv[3])
def observe(builder,targets,*,toolchain):
    plan=original_plan(builder,targets,toolchain=toolchain)
    lineage=plan["compiler_lineage"]
    if lineage["schema"]==2 and targets==["epsilon"]:
        adopted=builder.compiler_adoption["generation"]
        receipt=portable_adoption._receipt_chain(builder.state/"image-build/imports"/adopted)[-1]
        roots=lineage["local_roots"]
        assert receipt["approval"]["subject"]["mode"]=="filesystem-only"
        assert toolchain.generation!=adopted and plan["extend_compiler"] is True
        assert roots==toolchain.manifest["inputs"]["compiler_lineage"]["local_roots"]+[toolchain.manifest["build_record"]["record"]]
        assert len(roots)==4 and all(re.fullmatch(r"sha256:[0-9a-f]{64}",key) for key in roots)
        assert all(builder.provenance.store.get(key)["kind"]=="development-generation" for key in roots)
        assert plan["opening"]["compiler_generation"]==toolchain.generation
        assert toolchain.root.is_dir()
        assert not capture.exists()
        capture.write_text(json.dumps(dict(plan=plan,receipt=receipt,state_path=str(builder.state),
                                           compiler_generation=toolchain.generation)))
    return plan
# Route the unchanged producer fixture through the installed command parsers,
# dispatch and operations on its actual Project. The disposable fixture has
# no controller registries or live resources; controller lifecycle coverage
# remains the separate exact installed reclamation job.
original_retire=portable_retention.retire_generations
original_delete=cleanup.delete_attempts
operations=[]
def invoke(main,argv):
    output=io.StringIO()
    with patch.object(sys,"argv",argv),contextlib.redirect_stdout(output):
        main()
    return json.loads(output.getvalue())
def retire(builder,*,generation=None,keep=None,apply=False):
    argv=["image-build","--package-dir",str(builder.package_dir),"--state-dir",str(builder.state)]
    if generation is not None:
        argv+=["generation-retire",generation,"--published"]
    else:
        argv+=["generation-retention","--keep",str(keep)]
    with patch.object(portable_retention,"retire_generations",original_retire):
        if keep==2 and apply:
            preview=invoke(image_cli.main,argv)
            assert len(preview["candidates"])==1 and not preview["removed"]
            # Also exercise explicit published-generation preview against
            # the same real root, without changing the fixture's keep-two apply.
            single=invoke(image_cli.main,argv[:5]+["generation-retire",preview["candidates"][0],"--published"])
            assert single["candidates"]==preview["candidates"] and not single["removed"]
            operations.append("explicit-preview")
        report=invoke(image_cli.main,argv+(["--apply"] if apply else []))
    operations.append(("retention",keep,apply))
    return report
def delete(builder,*,apply=False):
    argv=["image-build-cleanup","--state-dir",str(builder.state),"--delete-attempts"]
    with patch.object(cleanup,"delete_attempts",original_delete):
        preview=invoke(cleanup.main,argv)
        assert not preview["removed"]
        report=invoke(cleanup.main,argv+(["--apply"] if apply else []))
    if apply:
        assert report["removed"]==preview["paths"]
    operations.append(("delete-attempts",apply,len(report["removed"])))
    return report
with patch.object(ImageBuild,"plan_shared_open",observe), \
     patch.object(portable_retention,"retire_generations",retire), \
     patch.object(cleanup,"delete_attempts",delete):
    status=pytest.main(['-c','/dev/null','-p','no:cacheprovider','-q','-s',
        sys.argv[2]+'/test_compiler_extension.py::test_compiler_descendant_real_compile_link_reapproval_and_next_input'])
assert status==0, status
assert capture.is_file()
assert ('retention',3,False) in operations and ('retention',3,True) in operations
assert ('retention',2,True) in operations and 'explicit-preview' in operations
assert ('delete-attempts',True,4) in operations and ('delete-attempts',True,0) in operations
print('AGGREGATE_PR60_INSTALLED_PRUNING_DELETE_REAPPROVAL_PASS',flush=True)
assert all(Path(m.__file__).resolve().is_relative_to(Path(sys.prefix)) for m in modules)
print('AGGREGATE_PR60_INSTALLED_STRICT_TRUSTED_FILESYSTEM_GCC_PASS',flush=True)
"""
        subprocess.run([prefix/"bin/python","-I","-B","-c",corrected,pytest_site,
                        Path(__file__).resolve().parents[2]/"companions/image-build/tests",
                        descendant_capture/"plan.json"],
                        user=runner.pw_uid,group=runner.pw_gid,extra_groups=[],
                        env=dict(e.ENV,ZOG_REAL_COMPILER_FIXTURE="1",PYTEST_DISABLE_PLUGIN_AUTOLOAD="1"),
                        check=True,cwd="/",timeout=600)
        # Use the installed authority as root to publish/read back the exact
        # observed plan, not a synthetic local-root list or a grant.
        subprocess.run([prefix/"bin/python","-I","-B",Path(__file__).with_name("compiler_extension_installed.py"),
                        "publish-descendant",root,descendant_capture/"plan.json",
                        str(runner.pw_uid),str(runner.pw_gid)],
                        env=dict(e.ENV,GITHUB_ACTIONS="true",RUNNER_ENVIRONMENT="github-hosted"),
                        check=True,cwd="/",timeout=120)
        # Change an installed module and attempt to bless it with a forged
        # RECORD: original archive comparison must still reject.
        module=site/"zog/image_build/portable_authority.py"
        record=next(site.glob("zog-*.dist-info/RECORD"))
        old=module.read_bytes();original_record=record.read_text()
        module.write_bytes(old+b"\n# substituted\n")
        import csv,io
        rows=list(csv.reader(io.StringIO(original_record)))
        for row in rows:
            if row[0]=="zog/image_build/portable_authority.py":
                row[1]=e.record_hash(module.read_bytes());row[2]=str(module.stat().st_size)
        buf=io.StringIO();csv.writer(buf).writerows(rows);record.write_text(buf.getvalue())
        try:e.wheel_closure(prefix,site,refs,e.inventory([prefix]),e.platform_site(prefix,site))
        except e.Hold as exc:assert "installed wheel member differs" in str(exc)
        else:raise AssertionError("forged installed RECORD accepted")
        print("AGGREGATE_TAMPER_REFUSED")
    finally:shutil.rmtree(root)


if __name__=="__main__":main()
