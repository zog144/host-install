"""Disposable admission only: real supervisor checks, no recovery dispatch."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import sys
import time

ROOT=Path("/var/lib/zog-archive-recovery-manager-runtime")
STATE=Path("/var/lib/zog-archive-recovery-manager-fixture")
APPROVAL=Path("/etc/zog/archive-recovery-manager-fixture")
UNIT="/etc/systemd/system/zog-archive-ack-recovery.service"
spec=importlib.util.spec_from_file_location("selected_supervisor",ROOT/"archive_recovery_supervisor.py")
s=importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)


def load():
    raw=s.read_file(APPROVAL/"grant.json",private=True)
    digest=s.read_file(APPROVAL/"grant.sha256",private=True,limit=65).decode("ascii")
    value=json.loads(raw,object_pairs_hook=s.unique)
    s.need(s.canonical(value)==raw and s.digest(value)==digest,"grant digest differs")
    s.exact(value,"schema operation expires_at process manager runtime unit_sha256 systemctl_sha256 backing marker_sha256 namespaces")
    s.need(value["schema"]=="zog-archive-manager-fixture-v1" and value["operation"]=="dummy-observation"
           and type(value["expires_at"]) is int and 0<value["expires_at"]-time.time()<=120,"grant expired or foreign")
    return value,digest


def main():
    s.need(len(sys.argv)==1 and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,"bootstrap differs")
    deadline=time.monotonic()+30
    while not (APPROVAL/"grant.sha256").exists():
        s.need(time.monotonic()<deadline,"grant missing")
        time.sleep(.05)
    grant,digest=load()
    actual=s.proc_identity(os.getpid())
    s.need(actual==grant["process"] and actual["uid"]==actual["gid"]==[0,0,0,0],"grant belongs to another process")
    s.need(actual["invocation_id"]==os.environ["INVOCATION_ID"],"invocation differs")
    s.need(s.file_hash(UNIT)==grant["unit_sha256"],"unit changed")
    s.verify_manager(UNIT,actual,grant["manager"],grant["systemctl_sha256"],str(STATE))
    s.verify_runtime(grant["runtime"],[str(ROOT)])
    s.verify_companions(grant["runtime"])
    s.backing(STATE,grant["backing"])
    status=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    s.need(all(int(status[k].strip(),16)==(2 if k in ("CapEff","CapPrm","CapBnd") else 0)
               for k in ("CapEff","CapPrm","CapBnd","CapAmb","CapInh")),"capabilities differ")
    s.need(set(os.getgroups())<={0} and status["NoNewPrivs"].strip()=="1" and
           resource.getrlimit(resource.RLIMIT_CORE)==(0,0),"identity constraints differ")
    # A capability-limited process cannot inspect PID1 namespaces. The
    # trusted owner independently measured both views before approval.
    # Match our actual namespace identities to that bounded grant.
    ns=grant["namespaces"]
    s.exact(ns,"host_mnt host_net selected_mnt selected_net")
    s.need(os.readlink("/proc/self/ns/mnt")==ns["selected_mnt"]!=ns["host_mnt"]
           and os.readlink("/proc/self/ns/net")==ns["selected_net"]!=ns["host_net"],"namespaces not private")
    s.need(sorted(line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:])==["lo"],"network differs")
    s.harden()
    s.need(load()==(grant,digest),"grant changed")
    s.backing(STATE,grant["backing"])
    marker=s.read_file(STATE/"synthetic-marker",private=True,expected_mount=grant["backing"]["mount_id"])
    s.need(hashlib.sha256(marker).hexdigest()==grant["marker_sha256"],"marker changed")
    name=STATE/("consumed-"+actual["invocation_id"])
    raw=s.canonical(dict(invocation_id=actual["invocation_id"],grant_sha256=digest,operation_count=1,
                         credential_recovery=False))
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    try:
        s.need(os.write(fd,raw)==len(raw),"short receipt")
        os.fsync(fd)
    finally:os.close(fd)
    directory=os.open(STATE,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
    try:os.fsync(directory)
    finally:os.close(directory)
    try:fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    except FileExistsError:pass
    else:
        os.close(fd)
        raise s.Hold("duplicate operation permitted")
    print("ZOG_ARCHIVE_MANAGER_FIXTURE_ADMITTED",actual["invocation_id"],flush=True)


if __name__=="__main__":
    try:main()
    except Exception as error:
        print("ZOG_ARCHIVE_MANAGER_FIXTURE_HOLD",type(error).__name__,str(error),flush=True)
        raise SystemExit(1)
