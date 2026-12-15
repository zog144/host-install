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
        result=e.wheel_closure(prefix,site,refs,measured)
        receipt=json.loads((bundle/"aggregate-source-receipt.json").read_bytes())
        assert next(v["wheel"]["sha256"] for k,v in result.items() if k.startswith("zog-"))==receipt["aggregate_wheel"]
        assert subprocess.check_output([prefix/"bin/python","-I","-B","-m","pip","--isolated","check"],text=True).strip()=="No broken requirements found."
        script=r"""
import importlib.metadata as md, json,sys
from pathlib import Path
from zog.image_build import portable_authority
from zog.host_install import compiler_installation_evidence,compiler_current_verifier
from zog.host_deploy import compiler_adoption_authority
from zog.box_control.shared_builds import CLIENT_COMPLETE
from zog.root_control.shared_compilation import LIVE_ACTIVATION
from zog.root_control.shared_execution import CAPABILITY_COMPLETE
d=md.distribution('zog')
assert CLIENT_COMPLETE and not LIVE_ACTIVATION and not CAPABILITY_COMPLETE
eps={e.name:e.value for e in d.entry_points if e.group=='console_scripts'}
assert eps['host-install-compiler-installation-inspect']=='zog.host_install.compiler_installation_evidence:main'
assert eps['root-control']=='zog.root_control.daemon:main'
assert eps['image-build']=='zog.image_build.__main__:main'
assert eps['host-deploy-compiler-adoption-authority']=='zog.host_deploy.compiler_adoption_authority:main'
assert eps['host-install-compiler-verify-current']=='zog.host_install.compiler_current_verifier:main'
assert all(Path(m.__file__).is_relative_to(Path(sys.prefix)) for m in (portable_authority,compiler_installation_evidence,compiler_current_verifier,compiler_adoption_authority))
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
        # Actual installed RootControlDaemon transport only in disposable CI.
        # No manager activation, shared startup configuration or grant.
        sock=root/"read-only-probe.sock"
        daemon=subprocess.Popen([prefix/"bin/python","-I","-B","-c",
            "import sys;from zog.root_control.daemon import RootControlDaemon;RootControlDaemon(sys.argv[1],socket_group_gid=int(sys.argv[2])).serve()",
            str(sock),str(runner.pw_gid)],env=e.ENV,cwd="/",stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+10
            while not sock.exists():
                assert daemon.poll() is None and time.monotonic()<deadline
                time.sleep(.05)
            observed=e.probe_peer(str(prefix/"bin/python"),sock,daemon.pid,(runner.pw_uid,runner.pw_gid),[])
            assert observed["transport_only"] and observed["peer"]==[runner.pw_uid,runner.pw_gid]
            print("AGGREGATE_KERNEL_TRANSPORT_PEER_PASS",observed["peer"])
        finally:
            daemon.terminate();daemon.wait(timeout=10)
            if sock.exists():sock.unlink()
        # Exercise exact PR48 descriptor consumption using a protected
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
        try:e.wheel_closure(prefix,site,refs,e.inventory([prefix]))
        except e.Hold as exc:assert "installed wheel member differs" in str(exc)
        else:raise AssertionError("forged installed RECORD accepted")
        print("AGGREGATE_TAMPER_REFUSED")
    finally:shutil.rmtree(root)


if __name__=="__main__":main()
