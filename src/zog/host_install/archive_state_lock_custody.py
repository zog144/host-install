"""Descriptor-anchored STATE and original application-lock custody.

Internal offline installer primitive. Pins must come from independently
authenticated installation and original lock evidence, never this module's
own observation of a newly substituted path. No native adapter or approval.
"""
from contextlib import ExitStack, contextmanager
import fcntl
import copy
import os
from pathlib import Path
import stat

from .archive_ack_recovery import need, exact, digest


def identity(st):
    return dict(dev=st.st_dev,ino=st.st_ino,uid=st.st_uid,gid=st.st_gid,
                mode=stat.S_IMODE(st.st_mode))


def mount_id(fd):
    # Linux fdinfo identifies the actual opened mount, including same-device
    # bind mounts. Device number alone is insufficient.
    with open("/proc/self/fdinfo/"+str(fd),"r",encoding="ascii") as stream:
        rows=[line.split()[1] for line in stream if line.startswith("mnt_id:")]
    need(len(rows)==1 and rows[0].isdigit(),"unavailable opened mount identity")
    return int(rows[0])


def parts(value):
    need(type(value) is str and value.startswith("/") and value!="/"
         and str(Path(value))==value and ".." not in Path(value).parts,
         "noncanonical protected path")
    return Path(value).parts[1:]


def _prefixes(path):
    return ["/"+"/".join(path[:n]) for n in range(1,len(path)+1)]


class StateLockCustody:
    """Hold original app lock after receiver owner lock, with named rechecks.

    verify_backing is the independent native installation/backing observer;
    it must raise if the selected installation/STATE filesystem/partition
    evidence is unavailable or changed. Runtime and signer proof remain
    separate. Mount IDs are observed per invocation, not durable across reboot.
    """
    def __init__(self,pin,approved_sha256,*,verify_backing):
        exact(pin,"schema state backend owner app_lock app_uid app_gid identities")
        need(type(pin["schema"]) is int and pin["schema"]==1
             and digest(pin)==approved_sha256,"independent custody pin differs")
        need(pin["backend"] in ("root-directory","partition")
             and callable(verify_backing),"independent STATE backing check required")
        self.state=parts(pin["state"])
        self.owner=parts(pin["owner"])
        self.app=parts(pin["app_lock"])
        need(self.owner[:len(self.state)]==self.state and
             self.app[:len(self.state)]==self.state and
             len(self.owner)>len(self.state) and len(self.app)>len(self.state)
             and self.app[:len(self.owner)]!=self.owner,
             "owner and app lock must be distinct descendants of STATE")
        need(all(type(pin[k]) is int and 0<pin[k]<2**32-1 for k in ("app_uid","app_gid")),
             "invalid application account")
        expected={"/",*_prefixes(self.owner),*_prefixes(self.app)}
        exact(pin["identities"]," ".join(expected))
        for path,row in pin["identities"].items():
            exact(row,"dev ino uid gid mode")
            need(all(type(v) is int and v>=0 for v in row.values()) and row["ino"]>0
                 and not row["mode"]&0o7022,"unsafe selected inode metadata")
            is_app=path in _prefixes(self.app)[len(self.state):]
            need((row["uid"],row["gid"]) in (
                {(0,0),(pin["app_uid"],pin["app_gid"])} if is_app else {(0,0)}),
                "unexpected protected ancestry owner")
        row=pin["identities"][pin["app_lock"]]
        need((row["uid"],row["gid"],row["mode"])==(pin["app_uid"],pin["app_gid"],0o600),
             "app lock must be original private app-owned file")
        self.pin=copy.deepcopy(pin)
        self.backing=verify_backing

    @contextmanager
    def hold(self):
        with ExitStack() as stack:
            opened={}
            def track(fd):
                stack.callback(os.close,fd)
                return fd
            root=track(os.open("/",os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC))
            opened["/"]=root
            def check(fd,path):
                st=os.fstat(fd)
                need(identity(st)==self.pin["identities"][path],"original custody identity differs: "+path)
                if path==self.pin["app_lock"]:
                    need(stat.S_ISREG(st.st_mode) and st.st_nlink==1,"unsafe application lock")
                else:need(stat.S_ISDIR(st.st_mode),"unsafe custody ancestor")
            check(root,"/")
            for chain in (self.owner,self.app):
                parent=root
                for path,leaf in zip(_prefixes(chain),chain):
                    if path not in opened:
                        flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
                        if path!=self.pin["app_lock"]:flags|=os.O_DIRECTORY
                        opened[path]=track(os.open(leaf,flags,dir_fd=parent))
                    fd=opened[path];check(fd,path);parent=fd
            state=opened[self.pin["state"]]
            state_mount=mount_id(state)
            root_mount=mount_id(root)
            need((state_mount==root_mount)==(self.pin["backend"]=="root-directory"),
                 "STATE mount type differs")
            lock=opened[self.pin["app_lock"]]
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:
                need(False,"original app lock is busy")
            def guard():
                self.backing()
                for path,fd in opened.items():
                    check(fd,path)
                    if path!="/":
                        parent,name=path.rsplit("/",1)
                        named=os.stat(name,dir_fd=opened[parent or "/"],follow_symlinks=False)
                        need(identity(named)==identity(os.fstat(fd)),
                             "named custody ancestor/lock replaced")
                        flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
                        if path!=self.pin["app_lock"]:flags|=os.O_DIRECTORY
                        reopened=os.open(name,flags,dir_fd=opened[parent or "/"])
                        try:
                            check(reopened,path)
                            need(mount_id(reopened)==mount_id(fd),"named custody mount replaced")
                        finally:os.close(reopened)
                    if path==self.pin["state"] or path.startswith(self.pin["state"]+"/"):
                        need(mount_id(fd)==state_mount and os.fstat(fd).st_dev==os.fstat(state).st_dev,
                             "foreign nested STATE mount")
                need(mount_id(root)==root_mount,"root mount changed")
            guard()
            yield guard
            guard()
