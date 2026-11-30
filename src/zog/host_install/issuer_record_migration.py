"""Offline same-filesystem issuer record epoch migration.

Internal installer primitive, not a live CLI. The native owner must establish
persistent all-consumer fences and authenticated retained backing. No service
start, credential read, operation authorization, or writable mount installation.
"""
from contextlib import ExitStack
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import uuid

from .state_contract import canonical, digest, fields, identifier, require, sha
from .state_inspect import directory, metadata
from .state_io import ensure_directory, lock, raw, rename_new

SCHEMA = "zog-issuer-record-migration-v1"
ROLES = ("provision_lock", "installed", "receiver_lock", "ledger", "operation")
LIMIT = 131072


def check(ok, why):
    require(ok, "issuer-record-migration", why)


def inode(st):
    return dict(dev=st.st_dev, ino=st.st_ino, uid=st.st_uid, gid=st.st_gid,
                mode=stat.S_IMODE(st.st_mode))


def _same(st, expected):
    return inode(st) == {k: expected[k] for k in ("dev","ino","uid","gid","mode")}


def _directory(fd, name):
    try:
        child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                        os.O_CLOEXEC, dir_fd=fd)
    except FileNotFoundError:
        return None
    try:
        metadata(child, 0, 0, 0o700)
        check(os.fstat(child).st_dev == os.fstat(fd).st_dev, "foreign backing device")
        return child
    except BaseException:
        os.close(child)
        raise


def _read(parent, name):
    try:
        handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                         os.O_CLOEXEC, dir_fd=parent)
    except FileNotFoundError:
        return None
    try:
        before = os.fstat(handle)
        metadata(handle, 0, 0, 0o600, False)
        check(before.st_dev == os.fstat(parent).st_dev and before.st_size <= LIMIT,
              "foreign/oversized record")
        data = bytearray()
        while len(data) <= LIMIT:
            piece = os.read(handle, min(8192, LIMIT+1-len(data)))
            if not piece:
                break
            data.extend(piece)
        after = os.fstat(handle)
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        def stamp(s):
            return (inode(s),s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        check(stamp(before)==stamp(after)==stamp(named) and len(data)==before.st_size,
              "record changed during read")
        return ({**inode(before), "size":len(data), "sha256":hashlib.sha256(data).hexdigest()},
                bytes(data))
    finally:
        os.close(handle)


def _json(data):
    def pairs(rows):
        out={}
        for k,v in rows:
            check(k not in out,"duplicate record field")
            out[k]=v
        return out
    return json.loads(data,object_pairs_hook=pairs)


def _plan(plan, approved):
    fields(plan, "schema kind migration_id host_id installation_id state_volume_id project authority "
                 "project_lock entries")
    check(type(plan["schema"]) is int and plan["schema"]==1 and plan["kind"]==SCHEMA
          and digest(plan)==approved,"independently approved exact migration plan required")
    sha(approved)
    for k in ("migration_id","host_id","installation_id","state_volume_id"):
        identifier(plan[k])
    p=Path(plan["project"])
    check(p.is_absolute() and str(p)==plan["project"] and ".." not in p.parts and p!=Path("/"),
          "canonical Project required")
    for value in (plan["authority"],plan["project_lock"]):
        fields(value,"dev ino uid gid mode")
        check(all(type(n) is int and n>=0 for n in value.values()) and value["ino"]>0,
              "invalid selected inode")
    fields(plan["entries"]," ".join(ROLES))
    check(all(plan["entries"][k] is not None for k in ("provision_lock","receiver_lock")),
          "existing original locks required")
    for v in plan["entries"].values():
        if v is not None:
            fields(v,"dev ino uid gid mode size sha256")
            check(all(type(v[k]) is int and v[k]>=0 for k in ("dev","ino","uid","gid","mode","size"))
                  and v["dev"]==plan["authority"]["dev"] and v["ino"]>0
                  and (v["uid"],v["gid"],v["mode"])==(0,0,0o600)
                  and v["size"]<=LIMIT,"invalid original record witness")
            sha(v["sha256"])
    witnesses=[(v["dev"],v["ino"]) for v in plan["entries"].values() if v is not None]
    witnesses.append((plan["project_lock"]["dev"],plan["project_lock"]["ino"]))
    check(len(witnesses)==len(set(witnesses)), "aliased original lock or record")
    k=hashlib.sha256(str(p).encode()).hexdigest()
    return k,dict(provision_lock=k+".lock",installed=k+".installed.json",
                  receiver_lock=k+".operation.json.lock",ledger=k+".credential-ledger.json",
                  operation=k+".operation.json")


def _move(src,dst,name):
    call=ctypes.CDLL(None,use_errno=True).renameat2
    call.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    call.restype=ctypes.c_int
    if call(src,os.fsencode(name),dst,os.fsencode(name),1):
        number=ctypes.get_errno()
        raise OSError(number,os.strerror(number),name)
    os.fsync(src);os.fsync(dst)


def _journal(fd,name,value,checkpoint):
    """Create-once durable record via complete unique temp + no-replace rename."""
    expected=canonical(value)
    found=raw(fd,name)
    if found is not None:
        check(found==expected,"migration journal conflict")
        os.fsync(fd)
        return
    tmp=".attempt-"+uuid.uuid4().hex
    handle=os.open(tmp,os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,0o600,dir_fd=fd)
    try:
        os.fchmod(handle,0o600)
        rest=memoryview(expected)
        while rest:
            n=os.write(handle,rest)
            check(n>0,"short migration journal write")
            rest=rest[n:]
        os.fsync(handle)
    finally:
        os.close(handle)
    checkpoint("before:"+name)
    rename_new(fd,tmp,name)
    os.fsync(fd)
    checkpoint("after:"+name)


def execute(authority, journal, project_lock_fd, plan, approved, *,
            verify_backing, verify_fenced, verify_quiescent, rollback=False,
            checkpoint=lambda _:None):
    """Move existing original inodes under exclusive maintenance fences.

    FDs must be selected by independently reviewed native installer. Callbacks
    must raise on unavailable evidence; verify_quiescent receives only the
    nonsecret retained records and must use the selected protocol validators.
    Rollback is precommit only. The durable epoch record is NOT a launch grant.
    """
    check(os.geteuid()==0 and os.getegid()==0,"root installer required")
    k,names=_plan(plan,approved)
    metadata(authority,0,0,0o700)
    metadata(journal,0,0,0o700)
    check(_same(os.fstat(authority),plan["authority"])
          and os.fstat(journal).st_dev==os.fstat(authority).st_dev
          and os.fstat(journal).st_ino!=os.fstat(authority).st_ino,
          "authority/journal backing differs")
    def fence():
        verify_backing(plan)
        verify_fenced(plan)
        st=os.fstat(project_lock_fd)
        check(_same(st,plan["project_lock"]) and stat.S_ISREG(st.st_mode)
              and st.st_nlink==1 and not st.st_mode & 0o022,"ProjectLock differs")
        parent=directory(str(Path(plan["project"])/"state"))
        try:
            named=os.stat("box-control.lock",dir_fd=parent,follow_symlinks=False)
            check(_same(named,plan["project_lock"]) and stat.S_ISREG(named.st_mode)
                  and named.st_nlink==1,"named ProjectLock replaced")
        finally:os.close(parent)
    with ExitStack() as stack:
        stack.enter_context(lock(journal,"migration.lock"))
        def track(fd):
            if fd is not None:stack.callback(os.close,fd)
            return fd
        fence()
        old_receipts=track(_directory(authority,"https-receipts"))
        check(old_receipts is not None,"original receipt parent missing")
        record_parent=track(_directory(authority,"records"))
        records=track(_directory(record_parent,k)) if record_parent is not None else None
        receipts=track(_directory(old_receipts,k))
        old={role:(authority if role in ("provision_lock","installed") else old_receipts)
             for role in ROLES}
        def new(role):
            return records if role in ("provision_lock","installed") else receipts
        def named(parent,name,fd):
            if fd is None:
                return
            st=os.stat(name,dir_fd=parent,follow_symlinks=False)
            check(stat.S_ISDIR(st.st_mode) and inode(st)==inode(os.fstat(fd)),
                  "selected directory replaced")
        def sync_directories():
            # A visible name can survive a process interruption before its
            # containing directory was synced. Reestablish every barrier,
            # including A/records, which is not a record-rename endpoint.
            fence()
            scan()
            for child, parent in ((records,record_parent),(receipts,old_receipts),
                                  (record_parent,authority),(old_receipts,authority)):
                if child is not None:
                    os.fsync(child)
                    os.fsync(parent)
            fence()
            scan()
        def scan():
            named(authority,"https-receipts",old_receipts)
            named(authority,"records",record_parent)
            if record_parent is not None:
                named(record_parent,k,records)
            named(old_receipts,k,receipts)
            for parent in (authority,old_receipts):
                for name in os.listdir(parent):
                    # Refuse pending provisioning/atomic publications for
                    # this exact Project; unrelated Projects are not adopted.
                    if name.startswith("."+k) or name==k+".pending.json":
                        check(False,"unresolved original publication")
            for fd,allowed in ((records,{names[x] for x in ("provision_lock","installed")}),
                               (receipts,{names[x] for x in ("receiver_lock","ledger","operation")})):
                if fd is not None:
                    check(set(os.listdir(fd))<=allowed,"foreign or pending destination record")
            where={}; payload={}
            for role in ROLES:
                expected=plan["entries"][role]
                first=_read(old[role],names[role])
                second=_read(new(role),names[role]) if new(role) is not None else None
                check(not (first and second),"duplicate active path epochs")
                actual=first or second
                check((actual[0] if actual else None)==expected,"original record inode or bytes differ")
                where[role]="old" if first else ("new" if second else "absent")
                payload[role]=actual[1] if actual else None
            return where,payload
        intent={"schema":1,"kind":SCHEMA,"plan_sha256":approved}
        prior=raw(journal,"intent.json")
        if prior is None:
            check(not rollback and records is None and receipts is None,
                  "unowned destination or rollback without intent")
        else:
            check(prior==canonical(intent),"foreign migration intent")
        where,_=scan()
        # Lock exactly the original inodes, whichever side currently owns
        # their name, and keep them across all renames and journal publication.
        for role in ("receiver_lock","project_lock","provision_lock"):
            if role=="project_lock":
                fd=os.dup(project_lock_fd)
            else:
                parent=old[role] if where[role]=="old" else new(role)
                fd=os.open(names[role],os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK |
                           os.O_CLOEXEC,dir_fd=parent)
            track(fd)
            if role!="project_lock":
                check(_same(os.fstat(fd),plan["entries"][role]),"selected lock replaced")
            try:
                fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                check(False,"original lock is busy")
            stack.callback(fcntl.flock,fd,fcntl.LOCK_UN)
        fence()
        where,payload=scan()
        # Never infer completion from a missing operation or a write-ahead
        # record; exact selected validators independently check history.
        data={role:_json(payload[role]) if payload[role] is not None else None
              for role in ("installed","ledger","operation")}
        op,ledger=data["operation"],data["ledger"]
        if op is not None:
            check(type(op) is dict and op.get("schema")=="zog-issuer-https-recovery-v1"
                  and op.get("phase") in ("installed","cancelled")
                  and op.get("acknowledged") is True and ledger is not None
                  and op.get("ledger")==ledger,"uncertain or unacknowledged operation")
        elif ledger is not None:
            check(type(ledger) is dict and ledger.get("requests")==[],"unresolved ledger history")
        verify_quiescent(plan,data)
        committed=raw(journal,"epoch.json")
        reversed_epoch=raw(journal,"rollback.json")
        direction=raw(journal,"rollback-intent.json")
        check(committed is None or (reversed_epoch is None and direction is None),
              "conflicting epoch directions")
        if committed:
            target={"records":inode(os.fstat(records)) if records is not None else None,
                    "receipts":inode(os.fstat(receipts)) if receipts is not None else None}
            check(records is not None and receipts is not None and
                  raw(journal,"destinations.json")==canonical(target),
                  "committed destination identities differ")
            check(not rollback and committed==canonical({**intent,"epoch":"per-project"})
                  and "old" not in where.values(),"committed epoch cannot be rolled back")
            sync_directories()
            os.fsync(journal)
            return {"status":"per-project-epoch-committed","activation_authorized":False}
        if reversed_epoch:
            target={"records":inode(os.fstat(records)) if records is not None else None,
                    "receipts":inode(os.fstat(receipts)) if receipts is not None else None}
            recorded=raw(journal,"destinations.json")
            check(recorded is None or recorded==canonical(target),"rollback destination identities differ")
            check(direction==canonical(intent),"missing or conflicting rollback intent")
            check(rollback and reversed_epoch==canonical({**intent,"epoch":"legacy"})
                  and "new" not in where.values(),"rolled back epoch cannot be reapplied")
            sync_directories()
            os.fsync(journal)
            return {"status":"legacy-epoch-restored","activation_authorized":False}
        check(direction is None or (rollback and direction==canonical(intent)),
              "rollback direction is durable")
        _journal(journal,"intent.json",intent,checkpoint)
        if rollback:
            _journal(journal,"rollback-intent.json",intent,checkpoint)
        if not rollback:
            if record_parent is None:
                record_parent=track(ensure_directory(authority,"records",0,0,0o700,checkpoint))
            if records is None:
                records=track(ensure_directory(record_parent,k,0,0,0o700,checkpoint))
            if receipts is None:
                receipts=track(ensure_directory(old_receipts,k,0,0,0o700,checkpoint))
        sync_directories()
        # Pin the newly provisioned directories before moving any original.
        target={"records":inode(os.fstat(records)) if records is not None else None,
                "receipts":inode(os.fstat(receipts)) if receipts is not None else None}
        if not rollback or raw(journal,"destinations.json") is not None:
            _journal(journal,"destinations.json",target,checkpoint)
        order=tuple(reversed(ROLES)) if rollback else ROLES
        for role in order:
            fence()
            where,_=scan()
            if where[role]==("new" if rollback else "old"):
                src,dst=(new(role),old[role]) if rollback else (old[role],new(role))
                _move(src,dst,names[role])
                checkpoint("moved:"+role)
            # Re-fsync both parents even on recovery of a completed rename.
            os.fsync(old[role])
            if new(role) is not None:os.fsync(new(role))
        fence()
        where,_=scan()
        check(("new" if rollback else "old") not in where.values(),"incomplete path migration")
        name,epoch=("rollback.json","legacy") if rollback else ("epoch.json","per-project")
        sync_directories()
        _journal(journal,name,{**intent,"epoch":epoch},checkpoint)
        return {"status":"legacy-epoch-restored" if rollback else "per-project-epoch-committed",
                "activation_authorized":False}
