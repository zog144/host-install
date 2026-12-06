"""Controlled file faults for the disposable hosted recovery fixture.

The caller owns tmpfs mounts, service lifecycle, grants and result assertions.
These helpers never change production code or an approved runtime inventory.
Only newly created fixture runtime copies and synthetic custody files are used.
"""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess


TRAILER = b"\nZOG_ARCHIVE_DISPOSABLE_ELF_TRAILER_V1\n"


def _need(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def _identity(info):
    return dict(dev=info.st_dev, ino=info.st_ino, uid=info.st_uid,
                gid=info.st_gid, mode=stat.S_IMODE(info.st_mode), size=info.st_size)


def _regular(path):
    info = path.lstat()
    _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
          "fault target must be a single-link regular file")
    return info


def _runtime_sha(path):
    # This function is used only for public runtime bytes, never custody keys.
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _mount(fd):
    ids = [line.split()[1] for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
           if line.startswith("mnt_id:")]
    _need(len(ids) == 1, "fault file mount identity unavailable")
    rows = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()
            if line.split()[0] == ids[0]]
    _need(len(rows) == 1, "fault file mount unavailable")
    row = rows[0]
    separator = row.index("-")
    return dict(id=int(ids[0]), point=row[4], flags=row[5].split(","),
                fstype=row[separator + 1], super_flags=row[separator + 3].split(","))


def _readonly_runtime(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
              and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022,
              "unprotected runtime fault file")
        mount = _mount(fd)
        _need(mount["fstype"] == "tmpfs" and "ro" in mount["flags"]
              and "ro" in mount["super_flags"] and os.fstatvfs(fd).f_flag & os.ST_RDONLY,
              "runtime fault requires readonly tmpfs backing")
        return mount, _identity(info)
    finally:
        os.close(fd)


def _sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stage_runtime_faults(staged, fault_root):
    """Create three loadable ELF copies before the caller remounts their tmpfs.

    Appending a trailer preserves every existing ELF byte and segment. The
    actual interpreter/extension/library file will differ from its approved
    digest when bound over the selected path. The copied ELF loader is intact.
    """
    root = Path(fault_root)
    info = root.lstat()
    _need(root.is_absolute() and stat.S_ISDIR(info.st_mode)
          and info.st_uid == os.geteuid() and not info.st_mode & 0o022
          and not any(root.iterdir()), "empty protected runtime fault directory required")
    runtime = staged["runtime"]
    prefix = staged["launch_prefix"]
    _need(len(prefix) == 8 and prefix[1:3] == ["--inhibit-cache", "--library-path"]
          and prefix[5:] == ["-I", "-S", "-B"], "unexpected selected runtime launch prefix")
    extensions = [Path(path) for path in runtime
                  if Path(path).name.startswith("_ctypes.") and path.endswith(".so")
                  and "lib-dynload" in Path(path).parts]
    _need(len(extensions) == 1, "missing or ambiguous selected ctypes extension")
    targets = dict(interpreter=Path(prefix[4]), native_extension=extensions[0],
                   native_library=Path(prefix[3]) / "libseccomp.so.2")
    cases = {}
    for name, target in targets.items():
        info = _regular(target)
        _need(str(target) in runtime and target != Path(prefix[0])
              and _runtime_sha(target) == runtime[str(target)],
              "original runtime fault target differs from approved bytes")
        source = root / (name + ".elf")
        with target.open("rb") as original, source.open("xb") as candidate:
            _need(original.read(4) == b"\x7fELF", "runtime fault target is not ELF")
            original.seek(0)
            shutil.copyfileobj(original, candidate)
            candidate.write(TRAILER)
            candidate.flush()
            os.fchmod(candidate.fileno(), stat.S_IMODE(info.st_mode))
            os.fsync(candidate.fileno())
        changed = _runtime_sha(source)
        _need(changed != runtime[str(target)], "runtime fault did not change selected bytes")
        cases[name] = dict(case=name, target=str(target), source=str(source),
                           expected_sha256=runtime[str(target)], replacement_sha256=changed)
    _sync_directory(root)
    return cases


@contextmanager
def bind_runtime_fault(case, *, assert_stopped):
    """Expose one changed ELF from readonly backing, then ordinarily unmount.

    The caller must stop and reap the selected child in its own finally block
    inside this context. The lifecycle check runs before setup and teardown.
    Runtime verification checks bytes before its later nested-mount check.
    """
    _need(callable(assert_stopped), "runtime fault lifecycle check required")
    assert_stopped()
    target, source = Path(case["target"]), Path(case["source"])
    original_mount, original_identity = _readonly_runtime(target)
    _need(original_mount["point"] != str(target), "runtime fault target already mounted")
    _readonly_runtime(source)
    _need(_runtime_sha(target) == case["expected_sha256"]
          and _runtime_sha(source) == case["replacement_sha256"]
          and case["replacement_sha256"] != case["expected_sha256"],
          "runtime fault commitments differ")
    mounted = False
    evidence = {**case, "original_identity": original_identity, "restored": False}
    try:
        subprocess.run(["mount", "--bind", str(source), str(target)], check=True, timeout=10)
        mounted = True
        subprocess.run(["mount", "-o", "remount,bind,ro,nosuid,nodev", str(target)],
                       check=True, timeout=10)
        changed_mount, changed_identity = _readonly_runtime(target)
        _need(changed_mount["point"] == str(target)
              and changed_mount["id"] != original_mount["id"]
              and _runtime_sha(target) == case["replacement_sha256"],
              "changed runtime binding unavailable")
        evidence.update(replacement_identity=changed_identity,
                        replacement_mount_id=changed_mount["id"])
        yield evidence
    finally:
        if mounted:
            assert_stopped()
            subprocess.run(["umount", str(target)], check=True, timeout=10)
            restored_mount, restored_identity = _readonly_runtime(target)
            _need(restored_mount["id"] == original_mount["id"]
                  and restored_identity == original_identity
                  and _runtime_sha(target) == case["expected_sha256"],
                  "original runtime target not restored")
            evidence["restored"] = True


@contextmanager
def substitute_custody_inode(case_name, target, holding, *, assert_stopped):
    """Substitute only a fresh fixture app-lock or synthetic signer-key inode.

    The original inode is renamed into the caller's existing protected holding
    directory on the same STATE mount. The key candidate contains the same 32
    synthetic bytes, never a new key; key bytes are not hashed, logged or returned.
    Restore only after child exit. Renaming changes ctime, so no timestamp identity
    is claimed. The caller retains any real pending journal evidence from refusal.
    """
    expected = {"app_lock": ("original-application.lock", 0),
                "signer_key": ("signer-key.raw", 32)}
    _need(case_name in expected and callable(assert_stopped), "unsupported custody fault")
    assert_stopped()
    target, holding = Path(target), Path(holding)
    name, size = expected[case_name]
    _need(target.is_absolute() and holding.is_absolute() and target.name == name
          and not holding.is_relative_to(target.parent)
          and not target.parent.is_relative_to(holding), "separate custody holding directory required")
    directory = holding.lstat()
    _need(stat.S_ISDIR(directory.st_mode) and directory.st_uid == os.geteuid()
          and stat.S_IMODE(directory.st_mode) == 0o700, "unprotected custody holding directory")
    saved = holding / (case_name + ".original")
    candidate = holding / (case_name + ".replacement")
    _need(not any(path.exists() or path.is_symlink() for path in (saved, candidate)),
          "existing custody fault evidence")
    original_fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    moved = installed = False
    replacement_identity = None
    evidence = None
    try:
        original = os.fstat(original_fd)
        _need(stat.S_ISREG(original.st_mode) and original.st_nlink == 1
              and stat.S_IMODE(original.st_mode) == 0o600 and original.st_size == size
              and _identity(target.lstat()) == _identity(original), "unexpected original custody member")
        holding_fd = os.open(holding, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            _need(os.fstat(holding_fd).st_dev == original.st_dev
                  and _mount(holding_fd)["id"] == _mount(original_fd)["id"],
                  "custody holding directory is outside original STATE mount")
        finally:
            os.close(holding_fd)
        # Only this fresh synthetic key is copied, within the protected fixture.
        payload = os.pread(original_fd, size + 1, 0)
        _need(len(payload) == size, "original custody member size changed")
        fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            if (os.fstat(fd).st_uid, os.fstat(fd).st_gid) != (original.st_uid, original.st_gid):
                os.fchown(fd, original.st_uid, original.st_gid)
            os.fchmod(fd, 0o600)
            remaining = memoryview(payload)
            while remaining:
                written = os.write(fd, remaining)
                _need(written > 0, "short custody fault candidate write")
                remaining = remaining[written:]
            os.fsync(fd)
            replacement_identity = _identity(os.fstat(fd))
        finally:
            os.close(fd)
        del payload
        original_identity = _identity(original)
        _need(replacement_identity["ino"] != original_identity["ino"]
              and all(replacement_identity[key] == original_identity[key]
                      for key in ("dev", "uid", "gid", "mode", "size")),
              "custody candidate does not isolate inode identity")
        os.rename(target, saved)
        moved = True
        os.rename(candidate, target)
        installed = True
        _sync_directory(holding)
        _sync_directory(target.parent)
        _need(_identity(_regular(target)) == replacement_identity
              and _identity(_regular(saved)) == original_identity,
              "custody substitution differs from retained original")
        evidence = dict(case=case_name, target=str(target), original=original_identity,
                        replacement=replacement_identity, restored=False)
        yield evidence
    finally:
        try:
            if moved:
                assert_stopped()
                if installed:
                    _need(_identity(_regular(target)) == replacement_identity,
                          "foreign custody target appeared during fault")
                    os.rename(target, candidate)
                _need(not target.exists() and not target.is_symlink(),
                      "custody target occupied during restoration")
                _need(_identity(_regular(saved)) == _identity(original),
                      "retained original custody inode differs")
                os.rename(saved, target)
                restored = _regular(target)
                _need(_identity(restored) == _identity(original)
                      and restored.st_mtime_ns == original.st_mtime_ns,
                      "original custody inode not restored")
                _sync_directory(holding)
                _sync_directory(target.parent)
                if evidence is not None:
                    evidence["restored"] = True
            if candidate.exists():
                _need(replacement_identity is not None
                      and _identity(_regular(candidate)) == replacement_identity,
                      "foreign custody candidate appeared during fault")
                candidate.unlink()
                _sync_directory(holding)
        finally:
            os.close(original_fd)
