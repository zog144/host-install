"""Namespace observations for the restricted archive recovery role.

Self process/namespace reads are real. The grant's host observations and
unrelated role constraints are fixtures, not native sandbox acceptance.
"""
import copy
import errno
import os
from pathlib import Path
from types import SimpleNamespace
import time

import pytest

from zog.host_install import archive_ack_recovery_role as role
from zog.host_install import archive_provider_receiver as owner


@pytest.fixture
def observed_role(monkeypatch):
    reads=[]
    replaced={}
    real_readlink=os.readlink

    def readlink(path, *args, **kwargs):
        name=os.fspath(path)
        reads.append(name)
        if name.startswith("/proc/1/ns/"):
            raise PermissionError(errno.EACCES, "PID1 namespace access denied", name)
        return replaced.get(name, real_readlink(path, *args, **kwargs))

    # Preserve actual self process reads while making unrelated role constraints
    # portable across a root development shell and an unprivileged CI runner.
    monkeypatch.setattr(role,"os",SimpleNamespace(
        getpid=os.getpid, geteuid=lambda:0, getegid=lambda:0,
        getgroups=lambda:[], readlink=readlink,
        environ={"INVOCATION_ID":"namespace-fixture"}))
    monkeypatch.setattr(role,"sys",SimpleNamespace(
        flags=SimpleNamespace(isolated=True),dont_write_bytecode=True))
    monkeypatch.setattr(role,"resource",SimpleNamespace(
        RLIMIT_CORE=0,getrlimit=lambda _: (0,0)))
    monkeypatch.setattr(role,"_file_sha",lambda _: "a"*64)
    monkeypatch.setattr(role,"_verify_runtime_files",lambda _: None)
    real_read_text=Path.read_text

    def read_text(path, *args, **kwargs):
        result=real_read_text(path,*args,**kwargs)
        if str(path)=="/proc/self/status":
            result="\n".join("NoNewPrivs:\t1" if line.startswith("NoNewPrivs:")
                             else "Seccomp:\t2" if line.startswith("Seccomp:")
                             else line for line in result.splitlines())
        if str(path)=="/proc/net/dev":
            result="header\nheader\nlo: 0\n"
        return result

    monkeypatch.setattr(Path,"read_text",read_text)
    monkeypatch.setattr(role,"_used_pid",None)
    return SimpleNamespace(reads=reads,replaced=replaced)


def grant_for(process):
    # Independent owner observations are synthetic; selected IDs are the
    # process's actual observed kernel identities, bound to the same grant.
    namespaces={"selected_mnt":process["mount_ns"],"selected_net":process["network_ns"]}
    for suffix in ("mnt","net"):
        selected=namespaces["selected_"+suffix]
        number=int(selected.split("[")[1][:-1])+1
        namespaces["host_"+suffix]=f"{suffix}:[{number}]"
    grant=dict(schema=role.SCHEMA,entrypoint=role.ENTRYPOINT,
               process=copy.deepcopy(process),namespaces=namespaces,
               runtime={process["executable"]:"a"*64,str(Path(role.__file__).resolve()):"a"*64},
               expires_at=int(time.time())+120)
    for field in ("unit_sha256","owner_pin_sha256","state_pin_sha256","signer_pin_sha256",
                  "public_key_sha256","original_delivery_sha256","original_request_sha256",
                  "policy_sha256","authority_sha256","original_receipt_pin_sha256","receipt_sha256"):
        grant[field]="a"*64
    return grant


def test_process_observes_self_without_pid1_access(observed_role):
    process=role._process()
    assert process["pid"]==os.getpid()
    assert process["mount_ns"]==os.readlink("/proc/self/ns/mnt")
    assert process["network_ns"]==os.readlink("/proc/self/ns/net")
    assert not any(path.startswith("/proc/1/ns/") for path in observed_role.reads)
    assert "private_mount" not in process and "private_network" not in process


def test_role_accepts_owner_namespaces_and_rechecks_self(observed_role):
    grant=grant_for(role._process())
    approved=role.journal.digest(grant)
    assert role.verify_role(grant,approved)
    observed_role.replaced["/proc/self/ns/mnt"]=grant["namespaces"]["host_mnt"]
    with pytest.raises(owner.ReceiverHold,match="process identity differs"):
        role.verify_role(grant,approved)
    assert not any(path.startswith("/proc/1/ns/") for path in observed_role.reads)


def test_namespace_evidence_is_bound_to_approved_digest(observed_role):
    grant=grant_for(role._process())
    approved=role.journal.digest(grant)
    grant["namespaces"]["host_mnt"]="mnt:[1]"
    observed_role.reads.clear()
    with pytest.raises(owner.ReceiverHold,match="unapproved or expired"):
        role.verify_role(grant,approved)
    assert observed_role.reads==[]


@pytest.mark.parametrize("defect",[
    "v1","missing-record","missing-member","extra-member","wrong-type",
    "bad-host-id","wrong-kind","zero-id","unicode-id","changed-mount",
    "changed-network","shared-mount","shared-network","stale-process",
])
def test_bad_namespace_grant_refuses_before_owner_or_signer(observed_role,defect):
    grant=grant_for(role._process())
    ns=grant["namespaces"]
    if defect=="v1":grant["schema"]="zog-archive-ack-recovery-role-v1"
    elif defect=="missing-record":del grant["namespaces"]
    elif defect=="missing-member":del ns["host_mnt"]
    elif defect=="extra-member":ns["unapproved"]=True
    elif defect=="wrong-type":ns["host_mnt"]=1
    elif defect=="bad-host-id":ns["host_mnt"]="unobserved"
    elif defect=="wrong-kind":ns["host_mnt"]="net:[1]"
    elif defect=="zero-id":ns["host_mnt"]="mnt:[0]"
    elif defect=="unicode-id":ns["host_mnt"]="mnt:[١]"
    elif defect=="changed-mount":ns["selected_mnt"]=ns["host_mnt"]
    elif defect=="changed-network":ns["selected_net"]=ns["host_net"]
    elif defect=="shared-mount":ns["host_mnt"]=ns["selected_mnt"]
    elif defect=="shared-network":ns["host_net"]=ns["selected_net"]
    elif defect=="stale-process":grant["process"]["starttime"]="0"

    class Untouched:
        def __getattribute__(self,name):
            raise AssertionError("owner or signer accessed before role refusal: "+name)

    with pytest.raises(owner.ReceiverHold):
        role.run_selected(grant,role.journal.digest(grant),jnl=Untouched(),signer=Untouched(),
                          policy={},authority={},request={},signed_delivery={})
    assert role._used_pid is None
    assert not any(path.startswith("/proc/1/ns/") for path in observed_role.reads)
