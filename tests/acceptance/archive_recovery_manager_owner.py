"""Real PID1 fixture; source admission, not complete production runtime."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT=Path("/var/lib/zog-archive-recovery-manager-runtime")
STATE=Path("/var/lib/zog-archive-recovery-manager-fixture")
APPROVAL=Path("/etc/zog/archive-recovery-manager-fixture")
UNIT=Path("/etc/systemd/system/zog-archive-ack-recovery.service")
HERE=Path(__file__).resolve().parent
SERVICE=UNIT.name
ROLES=[Path("/etc/systemd/system/zog-archive-fixture-unrelated-"+name+".service") for name in ("root","app")]


def run(*args,**kw):return subprocess.run(args,check=True,text=True,**kw)
def out(*args):return run(*args,stdout=subprocess.PIPE).stdout
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()


def manager(*keys):
    raw=out("/usr/bin/systemctl","--no-pager","--all","show","--property="+",".join(keys),SERVICE)
    value=dict(line.split("=",1) for line in raw.splitlines())
    assert set(value)==set(keys)
    return value


def write(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        assert os.write(fd,raw)==len(raw)
        os.fsync(fd)
    finally:os.close(fd)


def backing(s,pid):
    p=Path(f"/proc/{pid}/root")/str(STATE).lstrip("/")
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        mid=s.mount_id(fd)
        row,=[line.split() for line in Path(f"/proc/{pid}/mountinfo").read_text().splitlines()
              if line.split()[0]==str(mid)]
        sep=row.index("-")
        assert row[4]==str(STATE) and "rw" in row[5].split(",") and "rw" in row[sep+3].split(",")
        origin=STATE.stat()
        assert s.identity(fd)==[origin.st_dev,origin.st_ino]
        return dict(identity=s.identity(fd),mount_id=mid,mount_root=row[3],source=row[sep+2],
                    fstype=row[sep+1],major_minor=row[2],boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    finally:os.close(fd)


def invocation(s):
    end=time.monotonic()+15
    while time.monotonic()<end:
        values=manager(*s.MANAGER_KEYS)
        pid=int(values["MainPID"])
        if pid:
            try:proc=s.proc_identity(pid)
            except (OSError,s.Hold):pass
            else:
                if proc["invocation_id"]==values["InvocationID"] and proc["executable"]==str(Path("/usr/bin/python3").resolve()):return proc,values
        time.sleep(.05)
    raise AssertionError("manager did not launch selected process")


def exit_status():
    end=time.monotonic()+45
    while time.monotonic()<end:
        value=manager("ActiveState","Result","ExecMainStatus")
        if value["ActiveState"] in ("inactive","failed"):return value
        time.sleep(.05)
    raise AssertionError("fixture did not terminate")


def deny_roles(pid):
    for path,user in zip(ROLES,("root","nobody")):
        path.write_text(f"""[Unit]
Description=Disposable unrelated archive role
[Service]
Type=oneshot
User={user}
ExecStart=/usr/bin/python3 -I -S -B {ROOT}/unrelated.py {pid}
CapabilityBoundingSet=
NoNewPrivileges=yes
PrivateMounts=yes
PrivateNetwork=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
RestrictNamespaces=yes
InaccessiblePaths={STATE}
TemporaryFileSystem=/proc:ro /run:ro
StandardOutput=journal
StandardError=journal
""")
        path.chmod(0o644)
    run("systemctl","daemon-reload")
    for path in ROLES:
        result=subprocess.run(["systemctl","start",path.name],check=False)
        assert result.returncode==0,out("journalctl","-u",path.name,"--no-pager","-o","cat")
        assert "ZOG_ARCHIVE_UNRELATED_ROLE_DENIED" in out("journalctl","-u",path.name,"--no-pager","-o","cat")
        assert not (STATE/"foreign-write").exists()


def main():
    assert os.geteuid()==0 and Path("/proc/1/comm").read_text().strip()=="systemd"
    assert os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
    assert len(sys.argv)==3
    root_control,archive=map(lambda p:Path(p).resolve(),sys.argv[1:])
    assert not any(p.exists() or p.is_symlink() for p in (ROOT,STATE,APPROVAL,UNIT,*ROLES))
    assert manager("LoadState")["LoadState"]=="not-found"
    created=[];mounted=[]
    try:
        for path in (ROOT,STATE,APPROVAL):
            path.mkdir(mode=0o755 if path==ROOT else 0o700,parents=True)
            created.append(path)
        for path,mode in ((ROOT,"0755"),(STATE,"0700")):
            run("mount","-t","tmpfs","-o","mode="+mode+",nosuid,nodev","tmpfs",str(path))
            mounted.append(path)
        supervisor=root_control/"tools/archive_recovery_supervisor.py"
        spec=importlib.util.spec_from_file_location("owner_supervisor",supervisor)
        s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
        host=HERE.parents[1]/"src"
        for suffix,blob in s.CRITICAL.items():
            source=(root_control/"tools"/suffix if "/" not in suffix else
                    host/suffix if suffix.startswith("zog/host_install/") else archive/"src"/suffix)
            data=source.read_bytes()
            assert hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data,usedforsecurity=False).hexdigest()==blob,suffix
            target=ROOT/suffix;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
        for source,name in ((supervisor,"archive_recovery_supervisor.py"),
                            (HERE/"archive_recovery_manager_probe.py","probe.py"),
                            (HERE/"archive_recovery_manager_unrelated.py","unrelated.py")):
            shutil.copyfile(source,ROOT/name)
        runtime={str(p):sha(p) for p in ROOT.rglob("*") if p.is_file()}
        run("mount","-o","remount,ro,nosuid,nodev",str(ROOT))
        for p in (ROOT,*ROOT.parents):
            st=p.stat();print("runtime ancestor",p,st.st_uid,st.st_gid,oct(st.st_mode),flush=True)
        s.verify_runtime(runtime,[str(ROOT)]);s.verify_companions(runtime)
        marker=STATE/"synthetic-marker"
        write(marker,b"not a credential")
        marker_sha=sha(marker)
        shutil.copyfile(HERE/"archive_recovery_manager.service",UNIT);UNIT.chmod(0o644)
        run("systemd-analyze","verify",str(UNIT))
        run("systemctl","daemon-reload")
        unit_sha=sha(UNIT);systemctl_sha=sha(Path("/usr/bin/systemctl"))
        argv=b"/usr/bin/python3\0-I\0-S\0-B\0"+str(ROOT/"probe.py").encode()+b"\0"
        def approve(proc,values):
            assert proc["cmdline_sha256"]==hashlib.sha256(argv).hexdigest()
            assert proc["executable"]==str(Path("/usr/bin/python3").resolve())
            assert proc["executable_sha256"]==sha(Path(proc["executable"]))
            assert values["FragmentPath"]==str(UNIT) and values["DropInPaths"]==""
            assert values["ControlGroup"]=="/system.slice/"+SERVICE
            assert values["MainPID"]==str(proc["pid"]) and values["InvocationID"]==proc["invocation_id"]
            assert values["ReadWritePaths"]==str(STATE) and values["ProtectSystem"]=="strict"
            assert values["PrivateMounts"]==values["PrivateNetwork"]==values["NoNewPrivileges"]=="yes"
            assert values["CapabilityBoundingSet"]=="cap_dac_override" and sha(UNIT)==unit_sha and sha(marker)==marker_sha
            ns={}
            for name in ("mnt","net"):
                ns["host_"+name]=os.readlink("/proc/1/ns/"+name)
                ns["selected_"+name]=os.readlink(f"/proc/{proc['pid']}/ns/"+name)
                assert ns["host_"+name]!=ns["selected_"+name]
            grant=dict(schema="zog-archive-manager-fixture-v1",operation="dummy-observation",expires_at=int(time.time())+60,
                       process=proc,manager=values,runtime=runtime,unit_sha256=unit_sha,systemctl_sha256=systemctl_sha,
                       backing=backing(s,proc["pid"]),marker_sha256=marker_sha,namespaces=ns)
            write(APPROVAL/"grant.json",s.canonical(grant));write(APPROVAL/"grant.sha256",s.digest(grant).encode("ascii"))
            return grant
        def start():
            run("systemctl","start","--no-block",SERVICE)
            return invocation(s)
        proc,values=start()
        deny_roles(proc["pid"])
        assert not list(STATE.glob("consumed-*"))
        assert s.proc_identity(proc["pid"])==proc
        first=approve(proc,manager(*s.MANAGER_KEYS))
        assert exit_status()["Result"]=="success",out("journalctl","-u",SERVICE,"--no-pager","-o","cat")
        receipt=STATE/("consumed-"+proc["invocation_id"])
        retained=receipt.read_bytes()
        assert json.loads(retained)==dict(invocation_id=proc["invocation_id"],grant_sha256=s.digest(first),
                                         operation_count=1,credential_recovery=False)
        # Stale grant is deliberately left in place; second invocation refuses.
        run("systemctl","start",SERVICE)
        time.sleep(.1)
        assert exit_status()["Result"]=="exit-code"
        assert list(STATE.glob("consumed-*"))==[receipt] and receipt.read_bytes()==retained
        for name in ("grant.sha256","grant.json"):(APPROVAL/name).unlink()
        run("systemctl","reset-failed",SERVICE)
        proc2,values2=start()
        assert proc2["invocation_id"]!=proc["invocation_id"]
        second=approve(proc2,values2)
        assert exit_status()["Result"]=="success",out("journalctl","-u",SERVICE,"--no-pager","-o","cat")
        receipt2=STATE/("consumed-"+proc2["invocation_id"])
        assert json.loads(receipt2.read_bytes())["grant_sha256"]==s.digest(second)
        assert len(list(STATE.glob("consumed-*")))==2 and receipt.read_bytes()==retained
        assert sha(marker)==marker_sha and not (STATE/"foreign-write").exists()
        log=out("journalctl","-u",SERVICE,"--no-pager","-o","cat")
        assert "grant belongs to another process" in log and log.count("ZOG_ARCHIVE_MANAGER_FIXTURE_ADMITTED")==2
        print("ZOG_ARCHIVE_REAL_MANAGER_LAUNCH_PASS two distinct grants, stale refusal, unrelated roles denied",flush=True)
    finally:
        for unit in (UNIT,*ROLES):
            if unit.exists():
                subprocess.run(["systemctl","stop",unit.name],check=False)
                unit.unlink()
        subprocess.run(["systemctl","daemon-reload"],check=False)
        for path in reversed(mounted):run("umount",str(path))
        for path in reversed(created):
            if path.is_dir():shutil.rmtree(path)


if __name__=="__main__":main()
