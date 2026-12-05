"""Actual key-path refusals for existing constrained fixture role profiles."""
import errno
import os
from pathlib import Path
import sys

STATE = Path("/var/lib/zog-archive-recovery-integration-state")
KEY = STATE / "signer/signer-key.raw"
DENIED = {errno.EACCES, errno.EPERM, errno.ENOENT, errno.ENOTDIR, errno.EROFS}


def refused(path, flags):
    try:
        fd = os.open(path, flags | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
    except OSError as error:
        if error.errno not in DENIED:
            raise
    else:
        os.close(fd)
        raise RuntimeError("unrelated fixture role reached protected key or STATE")


if len(sys.argv) != 2 or not sys.argv[1].isdigit() or int(sys.argv[1]) <= 1:
    raise SystemExit("invalid selected recovery PID")
for path in (KEY, Path("/proc/1/root") / str(KEY).lstrip("/"),
             Path("/proc/self/root") / str(KEY).lstrip("/"),
             Path("/proc") / sys.argv[1] / "root" / str(KEY).lstrip("/")):
    for flags in (os.O_RDONLY, os.O_WRONLY):
        refused(path, flags)
refused(STATE / "foreign-write", os.O_WRONLY | os.O_CREAT | os.O_EXCL)
print("ZOG_ARCHIVE_ORIGINAL_KEY_ACCESS_REFUSED", os.geteuid(), flush=True)
