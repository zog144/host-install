"""Stage the disposable recovery fixture's complete existing Python runtime.

The owner supplies an empty, already mounted runtime directory and remounts it
readonly after staging. This builder creates no mounts, services or accounts.
It copies selected source and installed dependencies without changing them.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess


OS_PYTHON = Path("/usr/bin/python3")
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C"}
_SKIP_DIRS = {"__pycache__", "test", "tests", "site-packages", "dist-packages"}
_SKIP_FILES = {"sitecustomize.py", "usercustomize.py"}


def _need(condition, message):
    if not condition:
        raise RuntimeError(message)


def _sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _skip(name):
    # Installed Python config directories can contain linker inputs. Relocatable
    # objects and static archives are not runtime mappings or ldd inputs; retain
    # every executable/shared library and keep the loaded-map inventory check.
    return name in _SKIP_FILES or name.endswith((".pyc", ".pyo", ".pth", ".o", ".a"))


def _copy_file(source, target):
    source = source.resolve(strict=True)
    _need(source.is_file(), "runtime input is not a regular file: " + str(source))
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    if target.exists():
        _need(target.is_file() and not target.is_symlink() and
              _sha(source) == _sha(target), "conflicting runtime input: " + str(target))
        return
    shutil.copyfile(source, target)
    target.chmod(0o755 if source.stat().st_mode & 0o111 else 0o644)


def _copy_tree(source, target, *, skip_dirs=frozenset(), ancestry=()):
    source = source.resolve(strict=True)
    info = source.stat()
    node = (info.st_dev, info.st_ino)
    _need(stat.S_ISDIR(info.st_mode) and node not in ancestry,
          "invalid or cyclic runtime directory: " + str(source))
    target.mkdir(parents=True, exist_ok=True, mode=0o755)
    for entry in sorted(source.iterdir()):
        if _skip(entry.name):
            continue
        if entry.is_dir():
            if entry.name not in skip_dirs:
                _copy_tree(entry, target / entry.name, skip_dirs=skip_dirs,
                           ancestry=(*ancestry, node))
        else:
            _copy_file(entry, target / entry.name)


def _elf_identity(path):
    with path.open("rb") as stream:
        header = stream.read(20)
    if header[:4] != b"\x7fELF":
        return None
    _need(len(header) == 20, "truncated ELF runtime input")
    return header[4:6] + header[18:20]


def _libraries(path):
    result = subprocess.run(["/usr/bin/ldd", str(path)], check=False,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env=_ENV)
    _need(result.returncode == 0 and "=> not found" not in result.stdout,
          "unresolved ELF closure: " + str(path) + "\n" + result.stdout + result.stderr)
    return {Path(match.group(1)) for line in result.stdout.splitlines()
            if (match := re.search(r"(?:=>\s*)?(/\S+)\s+\(", line))}


def _seccomp(elf_identity):
    result = subprocess.run(["/sbin/ldconfig", "-p"], check=True,
                            stdout=subprocess.PIPE, text=True, env=_ENV)
    paths = {Path(line.rsplit("=>", 1)[1].strip()).resolve(strict=True)
             for line in result.stdout.splitlines()
             if re.match(r"\s*libseccomp\.so\.2\s", line) and "=>" in line}
    selected = [p for p in paths if _elf_identity(p) == elf_identity]
    _need(len(selected) == 1, "missing or ambiguous OS libseccomp")
    return selected[0]


def stage_runtime(runtime_root, source_roots, *, dependency_root, extra_files):
    """Return byte inventory, import roots and the copied-loader launch prefix.

    source_roots maps the four exact repository names to selected checkouts.
    dependency_root is an explicit pip target for the OS Python version.
    extra_files maps plain destination basenames to reviewed fixture sources.
    All outputs stay inside the caller's empty runtime mount. Executing the
    returned prefix requires LC_ALL=C and LANG=C to avoid host locale mappings.
    The actual /proc/self/exe is the copied ELF loader, not the Python binary.
    """
    root = Path(runtime_root)
    _need(root.is_absolute() and root.is_dir() and not root.is_symlink() and
          not any(root.iterdir()), "runtime destination must be an empty absolute directory")
    _need(set(source_roots) == {"root-control", "host-install", "archive-mirror", "host-identify"},
          "exact four source selections required")
    sources = {name: Path(path).resolve(strict=True) for name, path in source_roots.items()}
    dependencies = Path(dependency_root).resolve(strict=True)
    _need(dependencies.is_dir(), "installed dependency directory required")

    info = json.loads(subprocess.check_output([
        str(OS_PYTHON), "-I", "-S", "-B", "-c",
        "import json,sys,sysconfig; print(json.dumps(dict(version=f'{sys.version_info.major}.{sys.version_info.minor}',stdlib=sysconfig.get_path('stdlib'))))"
    ], text=True, env=_ENV))
    version = info["version"]
    _need(re.fullmatch(r"3\.[0-9]+", version), "unsupported OS Python version")
    python = root / "bin" / ("python" + version)
    lib = root / "lib"
    stdlib = lib / ("python" + version)
    site = root / "site"
    _copy_file(OS_PYTHON, python)
    python.chmod(0o755)
    _copy_tree(Path(info["stdlib"]), stdlib, skip_dirs=_SKIP_DIRS)
    _copy_tree(dependencies, site, skip_dirs=_SKIP_DIRS | {"bin"})
    for name in ("host-install", "archive-mirror", "host-identify", "root-control"):
        package = name.replace("-", "_")
        _copy_tree(sources[name] / "src" / "zog" / package, site / "zog" / package,
                   skip_dirs={"__pycache__"})

    supervisor_source = sources["root-control"] / "tools/archive_recovery_supervisor.py"
    supervisor = root / "archive_recovery_supervisor.py"
    _copy_file(supervisor_source, supervisor)
    _copy_file(sources["root-control"] / "tools/archive_provider_signer_journal.py",
               root / "archive_provider_signer_journal.py")
    for name, source in extra_files.items():
        _need(type(name) is str and Path(name).name == name and name not in ("", ".", "..")
              and not _skip(name), "invalid fixture runtime basename")
        _copy_file(Path(source), root / name)

    spec = importlib.util.spec_from_file_location("fixture_runtime_supervisor", supervisor_source)
    selected = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(selected)
    for suffix, expected in selected.CRITICAL.items():
        path = root / suffix if "/" not in suffix else site / suffix
        raw = path.read_bytes()
        actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw,
                              usedforsecurity=False).hexdigest()
        _need(actual == expected, "critical source selection differs: " + suffix)

    elf = _elf_identity(python)
    _need(elf is not None, "OS Python is not an ELF executable")
    needed = set()
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        abi = re.search(r"\.cpython-([0-9]+)[^.]*\.so$", path.name)
        _need(abi is None or abi.group(1) == version.replace(".", ""),
              "extension uses another Python ABI: " + str(path))
        identity = _elf_identity(path)
        if identity is not None:
            _need(identity == elf, "extension uses another ELF architecture: " + str(path))
            # Resolve the installed ELF's original $ORIGIN dependencies before
            # relocation; the selected loader later searches the copied lib dir.
            if path == python:
                original = OS_PYTHON
            elif path.is_relative_to(stdlib):
                original = Path(info["stdlib"]) / path.relative_to(stdlib)
            elif path.is_relative_to(site) and (dependencies / path.relative_to(site)).is_file():
                original = dependencies / path.relative_to(site)
            else:
                original = path
            needed.update(_libraries(original))
    python_libraries = _libraries(OS_PYTHON)
    loaders = [p for p in python_libraries if p.name.startswith(("ld-linux", "ld-musl"))]
    _need(len(loaders) == 1, "missing or ambiguous OS ELF loader")
    seccomp = _seccomp(elf)
    needed.update(python_libraries | _libraries(seccomp))
    for path in sorted(needed):
        _copy_file(path, lib / path.name)
    # Preserve the SONAME used by ctypes.CDLL, even if ldconfig names the real file.
    _copy_file(seccomp, lib / "libseccomp.so.2")
    loader = lib / loaders[0].name
    loader.chmod(0o755)

    runtime = {}
    for path in sorted(root.rglob("*")):
        details = path.lstat()
        _need(not stat.S_ISLNK(details.st_mode), "symlink in staged runtime")
        if stat.S_ISDIR(details.st_mode):
            path.chmod(0o755)
            continue
        _need(stat.S_ISREG(details.st_mode) and details.st_nlink == 1 and not _skip(path.name),
              "nonregular or excluded runtime member: " + str(path))
        runtime[str(path)] = _sha(path)
    _need(1 < len(runtime) <= 8192, "runtime inventory exceeds selected supervisor bound")
    return dict(runtime=runtime,
                runtime_roots=[str(site), str(stdlib), str(stdlib / "lib-dynload"), str(root)],
                launch_prefix=[str(loader), "--inhibit-cache", "--library-path", str(lib),
                               str(python), "-I", "-S", "-B"],
                supervisor=str(supervisor))
