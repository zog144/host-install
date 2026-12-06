"""Bounded archive ACK recovery role; internal trusted-supervisor entrypoint.

The root-control supervisor must select this exact entrypoint and supply an
independently approved immutable role grant and independently constructed
owner/signer context, NOT caller arguments or plugins. No CLI/RPC. This
source gate is not a native sandbox or a replacement for supervisor policy.
"""
import hashlib
import errno
import os
from pathlib import Path
import re
import resource
import stat
import sys
import time

from . import archive_ack_recovery as journal
from . import archive_provider_protected_ipc as ipc
from . import archive_terminal_recovery as terminal

SCHEMA="zog-archive-ack-recovery-role-v2"
ENTRYPOINT="zog.host_install.archive_ack_recovery_role.run_selected"
_used_pid=None


def _file_sha(path):
    p=Path(path)
    journal.need(p.is_absolute() and str(p)==path and ".." not in p.parts,
                 "noncanonical selected runtime path")
    for parent in p.parents:
        info=parent.lstat()
        journal.need(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,
                     "unprotected selected runtime ancestry")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        before=os.fstat(fd)
        journal.need(stat.S_ISREG(before.st_mode) and before.st_uid==0 and not before.st_mode&0o022,
                     "unprotected selected runtime file")
        with os.fdopen(os.dup(fd),"rb") as stream:
            result=hashlib.file_digest(stream,"sha256").hexdigest()
        after=os.fstat(fd)
        named=p.lstat()
        witness=lambda s:(s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        journal.need(witness(before)==witness(after)==witness(named),"selected runtime changed")
        return result
    finally:os.close(fd)


def _verify_runtime_files(runtime):
    """Hash every selected byte, sharing only this sweep's directory handles.

    Sorted paths keep siblings together. Each held ancestor is checked on
    entry and again against its name before leaving its subtree. Nothing is
    cached across guards; files are opened, hashed and compared on every call.
    The bounded descriptor chain is an optimization, not an admission rule:
    deep trees or descriptor pressure use the original per-file traversal.
    """
    paths=[]
    for path,expected in runtime.items():
        p=Path(path)
        journal.need(p.is_absolute() and str(p)==path and ".." not in p.parts,
                     "noncanonical selected runtime path")
        journal.sha(expected)
        paths.append((p.parts,path,expected))

    def original():
        for _,path,expected in paths:
            journal.need(_file_sha(path)==expected,"selected recovery runtime differs")

    if any(len(parts)>32 for parts,_,_ in paths):
        original()
        return

    def protected_directory(info):
        journal.need(stat.S_ISDIR(info.st_mode) and info.st_uid==0
                     and not info.st_mode&0o022,"unprotected selected runtime ancestry")

    def directory_identity(info):
        # Directory timestamps/size/link count may change due to unrelated
        # activity above the runtime; they are not selected custody facts.
        return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid)

    def file_identity(info):
        return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,
                info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns)

    directories=[]

    def close_directory():
        name,fd,before=directories.pop()
        try:
            named=os.stat(name,dir_fd=directories[-1][1] if directories else None,
                          follow_symlinks=False)
            after=os.fstat(fd)
            protected_directory(after)
            protected_directory(named)
            journal.need(directory_identity(before)==directory_identity(after)
                         ==directory_identity(named),"selected runtime ancestry changed")
        finally:
            os.close(fd)

    def open_directory(name):
        fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,
                   dir_fd=directories[-1][1] if directories else None)
        try:
            info=os.fstat(fd)
            protected_directory(info)
            directories.append((name,fd,info))
        except BaseException:
            os.close(fd)
            raise

    pressured=False
    try:
        open_directory("/")
        buffer=bytearray(256*1024)
        view=memoryview(buffer)
        for parts,_,expected in sorted(paths):
            parents=parts[:-1]
            common=0
            while (common<min(len(parents),len(directories))
                   and parents[common]==directories[common][0]):
                common+=1
            while len(directories)>common:
                close_directory()
            for name in parents[common:]:
                open_directory(name)
            parent=directories[-1][1] if directories else None
            fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,
                       dir_fd=parent)
            try:
                before=os.fstat(fd)
                journal.need(stat.S_ISREG(before.st_mode) and before.st_uid==0
                             and not before.st_mode&0o022,"unprotected selected runtime file")
                hashed=hashlib.sha256()
                while count:=os.readv(fd,(buffer,)):
                    hashed.update(view[:count])
                after=os.fstat(fd)
                named=os.stat(parts[-1],dir_fd=parent,follow_symlinks=False)
                journal.need(file_identity(before)==file_identity(after)==file_identity(named),
                             "selected runtime changed")
                journal.need(hashed.hexdigest()==expected,"selected recovery runtime differs")
            finally:
                os.close(fd)
        while directories:
            close_directory()
    except OSError as error:
        if error.errno not in (errno.EMFILE,errno.ENFILE):
            raise
        pressured=True
    finally:
        while directories:
            os.close(directories.pop()[1])
    if pressured:
        original()


def _process():
    status=dict(line.split(":",1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    # /proc stat comm may contain spaces and parentheses.
    start=Path("/proc/self/stat").read_text().rsplit(")",1)[1].split()[19]
    exe=os.readlink("/proc/self/exe")
    return dict(pid=os.getpid(),starttime=start,boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                invocation_id=os.environ.get("INVOCATION_ID",""),
                cgroup=Path("/proc/self/cgroup").read_text(),
                uid=os.geteuid(),gid=os.getegid(),groups=os.getgroups(),
                executable=exe,executable_sha256=_file_sha(exe),
                cmdline_sha256=hashlib.sha256(Path("/proc/self/cmdline").read_bytes()).hexdigest(),
                mount_ns=os.readlink("/proc/self/ns/mnt"),network_ns=os.readlink("/proc/self/ns/net"),
                interfaces=sorted(line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]),
                capabilities={k:status[k].strip() for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb")},
                no_new_privs=status["NoNewPrivs"].strip(),seccomp=status["Seccomp"].strip(),
                core_limit=list(resource.getrlimit(resource.RLIMIT_CORE)),
                isolated=bool(sys.flags.isolated and sys.dont_write_bytecode))


def _verify_namespaces(namespaces,process):
    # The trusted supervisor independently observes host and selected namespace
    # identities before approving this invocation's full grant. The restricted
    # process can inspect its own namespaces but cannot inspect PID1 with only
    # CAP_DAC_OVERRIDE. Recheck actual self identities on every role guard.
    journal.exact(namespaces,"host_mnt host_net selected_mnt selected_net")
    for name,kind in (("host_mnt","mnt"),("selected_mnt","mnt"),
                      ("host_net","net"),("selected_net","net")):
        value=namespaces[name]
        journal.need(type(value) is str and re.fullmatch(kind+r":\[[1-9][0-9]*\]",value),
                     "invalid approved namespace identity")
    journal.need(process["mount_ns"]==namespaces["selected_mnt"]!=namespaces["host_mnt"]
                 and process["network_ns"]==namespaces["selected_net"]!=namespaces["host_net"],
                 "recovery namespaces differ or are not private")


def verify_role(grant,approved_sha256,*,initial=False):
    """Read back actual process and approved runtime files before key access."""
    journal.exact(grant,"schema entrypoint process namespaces runtime unit_sha256 owner_pin_sha256 state_pin_sha256 signer_pin_sha256 public_key_sha256 original_delivery_sha256 original_request_sha256 policy_sha256 authority_sha256 original_receipt_pin_sha256 receipt_sha256 expires_at")
    journal.sha(approved_sha256)
    journal.need(journal.digest(grant)==approved_sha256 and grant["schema"]==SCHEMA
                 and grant["entrypoint"]==ENTRYPOINT and type(grant["expires_at"]) is int
                 and 0<grant["expires_at"]-time.time()<=900,"unapproved or expired recovery role")
    for key in ("unit_sha256","owner_pin_sha256","state_pin_sha256","signer_pin_sha256",
                "public_key_sha256","original_delivery_sha256","original_request_sha256",
                "policy_sha256","authority_sha256","original_receipt_pin_sha256","receipt_sha256"):
        journal.sha(grant[key])
    actual=_process()
    journal.need(actual==grant["process"],"recovery process identity differs")
    _verify_namespaces(grant["namespaces"],actual)
    journal.need(actual["uid"]==actual["gid"]==0 and set(actual["groups"])<={0}
                 and actual["interfaces"]==["lo"]
                 and actual["invocation_id"] and actual["cgroup"]
                 and actual["no_new_privs"]=="1" and actual["seccomp"]=="2"
                 and actual["core_limit"]==[0,0] and actual["isolated"],
                 "restricted recovery process constraints unavailable")
    runtime=grant["runtime"]
    journal.need(type(runtime) is dict and runtime.get(actual["executable"])==actual["executable_sha256"]
                 and str(Path(__file__).resolve()) in runtime and 1<len(runtime)<=8192,
                 "incomplete selected runtime inventory")
    _verify_runtime_files(runtime)
    if initial:
        # The trusted supervisor passes no unrelated inherited descriptors.
        # /proc enumeration itself may briefly expose its now-closed fd.
        for name in os.listdir("/proc/self/fd"):
            if name.isdigit() and int(name)>2:
                try:os.fstat(int(name))
                except OSError:continue
                journal.need(False,"unrelated inherited descriptor in recovery role")
    return True


def run_selected(grant,approved_sha256,*,jnl,signer,policy,authority,request,signed_delivery):
    """One terminal recovery operation, no unsigned witness callback input.

    Only the trusted root-control supervisor constructs this context from
    fixed protected owner selection; the verified runtime and unit/backing
    proof, capability minimality, no fork/exec/trace and isolation from other
    ordinary root roles must additionally be enforced by that supervisor.
    """
    def role(initial=False):
        verify_role(grant,approved_sha256,initial=initial)
    global _used_pid
    role(True)
    journal.need(_used_pid!=os.getpid(),"selected recovery process already consumed")
    _used_pid=os.getpid()
    journal.need(jnl.state_custody is not None
                 and journal.digest(jnl.pin)==grant["owner_pin_sha256"]
                 and journal.digest(jnl.state_custody.pin)==grant["state_pin_sha256"]
                 and journal.digest(signer.pin)==grant["signer_pin_sha256"]
                 and hashlib.sha256(jnl.key).hexdigest()==grant["public_key_sha256"]
                 and signer.public==jnl.key
                 and journal.digest(signed_delivery)==grant["original_delivery_sha256"]
                 and journal.digest(request)==grant["original_request_sha256"]
                 and journal.digest(policy)==grant["policy_sha256"]
                 and journal.digest(authority["signed_authorization"])==grant["authority_sha256"],
                 "recovery role owner, key, backing or delivery selection differs")
    def custody(**fds):
        role()
        signer.custody(**fds)
        role()
    # Existing signer checks exact actual held key/lock/STATE before reading
    # the key. The role guard wraps that descriptor check, not a path reopen.
    bound=type(signer)(Path(signer.pin["directory"]),signer.pin,grant["signer_pin_sha256"],
                       public_key=jnl.key,verify_custody=custody)
    def witness(challenge,number,guard):
        role()
        guard()
        # terminal._recover independently verifies actual app publication
        # immediately before and after this fixed-domain witness.
        return dict(schema=ipc.ACK_SCHEMA,kind="installed",
            **{k:policy[k] for k in ("host_id","registry_id","scope_id","installation_id",
                "state_volume_id","boot_id","invocation_id","credential_revision",
                "authority_revision","app_source_sha256")},
            request_id=request["request_id"],delivery_id=signed_delivery["delivery"]["delivery_id"],
            sequence=number,fresh_nonce=challenge["nonce"],
            witness={"status":"installed","installed_bytes_verified":True})
    from zog.archive_mirror import provider_credentials as provider
    from zog.host_identify import archive_credentials as ac
    name=provider.original_receipt_name(ac.provider_scope(authority["scope"]),
                                        signed_delivery["delivery"]["delivery_id"])
    return terminal._recover_original(jnl,policy=policy,authority=authority,signer=bound,witness=witness,
                            request=request,signed_delivery=signed_delivery,receipt_name=name,
                            approved_receipt_sha256=grant["receipt_sha256"],
                            _owner_pin_sha256=grant["original_receipt_pin_sha256"])
