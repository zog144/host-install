"""Complete-byte runtime sweeps and bounded, per-sweep ancestry sharing.

Every test reads real files and file descriptors.  The ordinary-user lane
substitutes only root-UID observations for its own test tree and ancestors;
it is not native ownership acceptance.  Under root the same tests use a
protected /var/lib directory and unmodified ownership observations.
"""
from collections import Counter
import errno
import hashlib
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace

import pytest

from zog.host_install import archive_ack_recovery_role as role
from zog.host_install import archive_provider_receiver as owner


class RootOwnerObservation:
    """Preserve all actual stat fields except an explicitly synthetic UID."""

    def __init__(self, actual):
        self.actual = actual
        self.st_uid = 0

    def __getattr__(self, name):
        return getattr(self.actual, name)


class ObservedOS:
    """Keep observation instrumentation local to the module under test."""

    def __init__(self, root, uid):
        self.root = root
        self.uid = uid

    def __getattr__(self, name):
        return getattr(os, name)

    def observed(self, path, actual):
        path = Path(os.fspath(path).removesuffix(" (deleted)"))
        selected = (path == self.root or self.root in path.parents
                    or path in self.root.parents)
        if self.uid != 0 and actual.st_uid == self.uid and selected:
            return RootOwnerObservation(actual)
        return actual

    def fstat(self, fd):
        return self.observed(os.readlink(f"/proc/self/fd/{fd}"), os.fstat(fd))

    def stat(self, path, *, dir_fd=None, follow_symlinks=True):
        actual = os.stat(path, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
        name = Path(path)
        if not name.is_absolute() and dir_fd is not None:
            name = Path(os.readlink(f"/proc/self/fd/{dir_fd}")) / name
        return self.observed(name, actual)


@pytest.fixture
def protected_tree(monkeypatch):
    uid = os.geteuid()
    # A home-directory scratch path avoids /tmp's legitimately unsafe ancestry
    # in the portable lane.  No existing path modes or owners are changed.
    parent = Path("/var/lib") if uid == 0 else Path.home().resolve()
    with tempfile.TemporaryDirectory(dir=parent, prefix="zog-runtime-sweep-") as name:
        root = Path(name)
        observations = ObservedOS(root, uid)
        monkeypatch.setattr(role, "os", observations)
        if uid != 0:
            actual_lstat = Path.lstat

            def observed_lstat(path, *args, **kwargs):
                return observations.observed(path, actual_lstat(path, *args, **kwargs))

            # The original per-file fallback uses Path.lstat.  Only its UID
            # observation changes; mode, identity and timestamps stay actual.
            monkeypatch.setattr(Path, "lstat", observed_lstat)
        descriptors_before = set(os.listdir("/proc/self/fd"))
        yield SimpleNamespace(root=root, os=observations, native=uid == 0)
        # Also see descriptors opened through dup/fdopen in the old fallback,
        # which the optimization's open/close instrumentation does not count.
        assert set(os.listdir("/proc/self/fd")) == descriptors_before


def member(root, relative, data=b"selected bytes\n", mode=0o644):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    path.write_bytes(data)
    path.chmod(mode)
    return path


def inventory(*paths):
    return {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}


class Descriptors:
    def __init__(self, observations, monkeypatch):
        self.live = set()
        self.peak = 0
        self.directories = Counter()
        self.files = Counter()
        self.bytes = Counter()
        self.reads = Counter()
        actual_open = observations.open
        actual_close = observations.close
        actual_readv = observations.readv

        def opened(path, flags, *args, **kwargs):
            fd = actual_open(path, flags, *args, **kwargs)
            self.live.add(fd)
            self.peak = max(self.peak, len(self.live))
            name = os.readlink(f"/proc/self/fd/{fd}")
            (self.directories if flags & os.O_DIRECTORY else self.files)[name] += 1
            return fd

        def closed(fd):
            actual_close(fd)
            self.live.discard(fd)

        def readv(fd, buffers):
            name = os.readlink(f"/proc/self/fd/{fd}")
            count = actual_readv(fd, buffers)
            self.bytes[name] += count
            self.reads[name] += 1
            return count

        monkeypatch.setattr(observations, "open", opened, raising=False)
        monkeypatch.setattr(observations, "close", closed, raising=False)
        monkeypatch.setattr(observations, "readv", readv, raising=False)


def on_first_read(observations, monkeypatch, action):
    actual = observations.readv
    called = []

    def readv(fd, buffers):
        count = actual(fd, buffers)
        if count and not called:
            called.append(True)
            action()
        return count

    monkeypatch.setattr(observations, "readv", readv, raising=False)
    return called


def test_every_byte_is_read_again_on_each_sweep(protected_tree, monkeypatch):
    files = [member(protected_tree.root, "selected/large", b"a" * 700001),
             member(protected_tree.root, "selected/small", b"small"),
             member(protected_tree.root, "selected/empty", b"")]
    selected = inventory(*files)
    descriptors = Descriptors(protected_tree.os, monkeypatch)
    for number in (1, 2):
        role._verify_runtime_files(selected)
        assert not descriptors.live
        for path in files:
            assert descriptors.files[str(path)] == number
            assert descriptors.bytes[str(path)] == number * path.stat().st_size
            assert descriptors.reads[str(path)] >= number


def test_same_size_change_with_restored_mtime_is_not_cached(protected_tree, monkeypatch):
    path = member(protected_tree.root, "selected/member", b"before")
    selected = inventory(path)
    descriptors = Descriptors(protected_tree.os, monkeypatch)
    role._verify_runtime_files(selected)
    original = path.stat()
    path.write_bytes(b"after!")
    os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
    assert path.stat().st_size == original.st_size
    assert path.stat().st_mtime_ns == original.st_mtime_ns
    with pytest.raises(owner.ReceiverHold, match="runtime differs"):
        role._verify_runtime_files(selected)
    assert not descriptors.live
    path.write_bytes(b"before")
    role._verify_runtime_files(selected)
    assert descriptors.files[str(path)] == 3
    assert descriptors.bytes[str(path)] == 3 * len(b"before")
    assert not descriptors.live


def test_failed_first_sweep_does_not_poison_fresh_retry(protected_tree, monkeypatch):
    path = member(protected_tree.root, "selected/member")
    selected = inventory(path)
    descriptors = Descriptors(protected_tree.os, monkeypatch)
    with pytest.raises(owner.ReceiverHold, match="runtime differs"):
        role._verify_runtime_files({str(path): "0" * 64})
    assert not descriptors.live
    role._verify_runtime_files(selected)
    assert descriptors.files[str(path)] == 2
    assert descriptors.bytes[str(path)] == 2 * path.stat().st_size
    assert not descriptors.live


@pytest.mark.parametrize("kind", ["parent", "file"])
def test_symlinks_before_sweep_are_refused(protected_tree, monkeypatch, kind):
    path = member(protected_tree.root, "selected/member")
    selected = inventory(path)
    target = path.parent if kind == "parent" else path
    retained = target.with_name("retained")
    target.rename(retained)
    target.symlink_to(retained, target_is_directory=kind == "parent")
    descriptors = Descriptors(protected_tree.os, monkeypatch)
    with pytest.raises((owner.ReceiverHold, OSError)):
        role._verify_runtime_files(selected)
    assert not descriptors.live


@pytest.mark.parametrize("kind", ["parent", "file"])
def test_same_bytes_replacement_during_hash_is_refused(protected_tree, monkeypatch, kind):
    path = member(protected_tree.root, "selected/member")
    selected = inventory(path)
    data = path.read_bytes()
    descriptors = Descriptors(protected_tree.os, monkeypatch)

    def replace():
        target = path.parent if kind == "parent" else path
        target.rename(target.with_name("retained"))
        if kind == "parent":
            path.parent.mkdir(mode=0o755)
        path.write_bytes(data)
        path.chmod(0o644)

    called = on_first_read(protected_tree.os, monkeypatch, replace)
    with pytest.raises(owner.ReceiverHold, match="runtime.*changed"):
        role._verify_runtime_files(selected)
    assert called and not descriptors.live


def test_file_write_during_hash_is_refused(protected_tree, monkeypatch):
    path = member(protected_tree.root, "selected/member", b"before")
    selected = inventory(path)
    descriptors = Descriptors(protected_tree.os, monkeypatch)
    called = on_first_read(protected_tree.os, monkeypatch,
                           lambda: path.write_bytes(b"after!"))
    with pytest.raises(owner.ReceiverHold, match="runtime changed"):
        role._verify_runtime_files(selected)
    assert called and not descriptors.live


def test_parent_changed_to_symlink_during_hash_is_refused(protected_tree, monkeypatch):
    path = member(protected_tree.root, "selected/member")
    selected = inventory(path)
    descriptors = Descriptors(protected_tree.os, monkeypatch)

    def replace():
        retained = path.parent.with_name("retained")
        path.parent.rename(retained)
        path.parent.symlink_to(retained, target_is_directory=True)

    called = on_first_read(protected_tree.os, monkeypatch, replace)
    with pytest.raises(owner.ReceiverHold, match="unprotected selected runtime ancestry"):
        role._verify_runtime_files(selected)
    assert called and not descriptors.live


@pytest.mark.parametrize("kind", ["parent", "file"])
@pytest.mark.parametrize("during", [False, True])
def test_unsafe_permissions_are_refused(protected_tree, monkeypatch, kind, during):
    path = member(protected_tree.root, "selected/member")
    selected = inventory(path)
    target = path.parent if kind == "parent" else path
    descriptors = Descriptors(protected_tree.os, monkeypatch)
    action = lambda: target.chmod(0o777 if kind == "parent" else 0o666)
    if during:
        called = on_first_read(protected_tree.os, monkeypatch, action)
    else:
        action()
    try:
        with pytest.raises(owner.ReceiverHold, match="unprotected|runtime changed"):
            role._verify_runtime_files(selected)
        if during:
            assert called
        assert not descriptors.live
    finally:
        target.chmod(0o755 if kind == "parent" else 0o644)


def test_siblings_share_ancestry_and_keep_descriptor_peak_bounded(protected_tree, monkeypatch):
    files = [member(protected_tree.root, f"selected/group-{n:03d}/{name}", b"bytes")
             for n in range(64) for name in ("one", "two")]
    selected = inventory(*reversed(files))
    descriptors = Descriptors(protected_tree.os, monkeypatch)
    role._verify_runtime_files(selected)
    ancestors = {str(parent) for path in files for parent in path.parents}
    assert set(descriptors.directories) == ancestors
    assert set(descriptors.directories.values()) == {1}
    assert descriptors.peak <= max(len(path.parts) for path in files)
    assert descriptors.bytes == Counter({str(path): 5 for path in files})
    assert not descriptors.live


@pytest.mark.parametrize("failure", [errno.EMFILE, errno.ENFILE])
def test_descriptor_pressure_closes_chain_before_original_fallback(protected_tree, monkeypatch, failure):
    files = [member(protected_tree.root, "selected/one"),
             member(protected_tree.root, "selected/two")]
    selected = inventory(*files)
    descriptors = Descriptors(protected_tree.os, monkeypatch)
    opened = protected_tree.os.open
    original = role._file_sha
    pressured = []
    fallbacks = []

    def pressure(path, flags, *args, **kwargs):
        if not flags & os.O_DIRECTORY and kwargs.get("dir_fd") is not None and not pressured:
            pressured.append(True)
            raise OSError(failure, "synthetic descriptor pressure")
        return opened(path, flags, *args, **kwargs)

    def per_file(path):
        assert not descriptors.live
        fallbacks.append(path)
        return original(path)

    monkeypatch.setattr(protected_tree.os, "open", pressure, raising=False)
    monkeypatch.setattr(role, "_file_sha", per_file)
    role._verify_runtime_files(selected)
    assert pressured and set(fallbacks) == set(selected)
    assert descriptors.peak > 1
    assert not descriptors.live


def test_deep_path_uses_original_verifier_without_traversal_descriptors(protected_tree, monkeypatch):
    prefix = "/".join(["deep"] * 34)
    files = [member(protected_tree.root, prefix + "/one"),
             member(protected_tree.root, prefix + "/two")]
    selected = inventory(*files)
    descriptors = Descriptors(protected_tree.os, monkeypatch)
    original = role._file_sha
    fallbacks = []

    def per_file(path):
        fallbacks.append(path)
        return original(path)

    monkeypatch.setattr(role, "_file_sha", per_file)
    role._verify_runtime_files(selected)
    assert set(fallbacks) == set(selected)
    assert not descriptors.directories
    assert not descriptors.live


def test_unrelated_ancestor_timestamp_and_link_changes_remain_accepted(protected_tree, monkeypatch):
    path = member(protected_tree.root, "selected/member")
    selected = inventory(path)
    before = protected_tree.root.stat()
    descriptors = Descriptors(protected_tree.os, monkeypatch)
    called = on_first_read(protected_tree.os, monkeypatch,
                           lambda: (protected_tree.root / "unrelated").mkdir())
    role._verify_runtime_files(selected)
    after = protected_tree.root.stat()
    assert called and after.st_nlink == before.st_nlink + 1
    assert descriptors.bytes[str(path)] == path.stat().st_size
    assert not descriptors.live


@pytest.mark.parametrize("mode", [0o400, 0o444, 0o600, 0o644, 0o755])
def test_existing_safe_file_modes_remain_accepted(protected_tree, monkeypatch, mode):
    path = member(protected_tree.root, "selected/member", mode=mode)
    selected = inventory(path)
    descriptors = Descriptors(protected_tree.os, monkeypatch)
    role._verify_runtime_files(selected)
    assert stat.S_IMODE(path.stat().st_mode) == mode
    assert not descriptors.live
