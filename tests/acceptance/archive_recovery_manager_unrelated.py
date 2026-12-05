"""Read/write refusals for two explicitly constrained disposable roles."""
import errno
import os
from pathlib import Path
import sys
state=Path("/var/lib/zog-archive-recovery-manager-fixture")
marker=state/"synthetic-marker"
assert int(sys.argv[1])>1
for path in (marker,Path("/proc/1/root")/str(marker).lstrip("/"),
             Path("/proc/self/root")/str(marker).lstrip("/"),
             Path("/proc")/sys.argv[1]/"root"/str(marker).lstrip("/")):
    for flags in (os.O_RDONLY,os.O_WRONLY):
        try:fd=os.open(path,flags|os.O_CLOEXEC|os.O_NOFOLLOW)
        except OSError as e:assert e.errno in (errno.EACCES,errno.EPERM,errno.ENOENT,errno.ENOTDIR,errno.EROFS)
        else:
            os.close(fd)
            raise AssertionError("unrelated service reached marker")
try:fd=os.open(state/"foreign-write",os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
except OSError as e:assert e.errno in (errno.EACCES,errno.EPERM,errno.ENOENT,errno.ENOTDIR,errno.EROFS)
else:
    os.close(fd)
    raise AssertionError("unrelated service wrote STATE")
print("ZOG_ARCHIVE_UNRELATED_ROLE_DENIED",os.geteuid(),flush=True)
