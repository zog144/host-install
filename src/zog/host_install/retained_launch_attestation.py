"""Additional retained-service launch gate. No service execution or activation.

Run with the exact interpreter using -I -B, after independent installed
runtime custody/byte approval. Separate component wheels only.
"""
import argparse
import hashlib
import importlib.metadata as md
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from . import beacon_profile as profile
from .state_contract import require

SERVICES = {
    "host-install-admission.service": ("host-install", "host-install", "zog.host_install.cli", ("state-admission-listen",), "root"),
    "host-discover-supervisor.service": ("host-discover-supervisor", "host-discover", "zog.host_discover.supervisor", ("serve-listen",), "root"),
    "host-discover-beacon.service": ("host-discover", "host-discover", "zog.host_discover.daemon", ("--managed-approved-beacon",), "host-discover"),
}
SOCKETS = ("host-install-admission.socket", "host-discover-supervisor.socket")
COMPANIONS = {"host-install", "host-discover", "host-identify"}
CODE = "retained-launch-binding"


def check(condition, message):
    require(condition, CODE, message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def protected_file(path):
    path = Path(path)
    profile._protected_ancestry(path, Path("/"))
    st = path.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "not a protected regular file")
    return path.read_bytes()


def verify_launcher(path, python, module, approved_sha):
    """Reject arbitrary wrappers, interpreter aliases and wrong entry targets."""
    path = Path(path)
    raw = protected_file(path)
    check(digest(raw) == approved_sha, "launcher differs from approved bytes")
    check(os.access(path, os.X_OK), "launcher is not executable")
    # Standard pip console script, not an arbitrary executable or shell shim.
    expected = (
        "#!" + str(python) + "\n"
        "# -*- coding: utf-8 -*-\n"
        "import re\nimport sys\nfrom " + module + " import main\n"
        "if __name__ == '__main__':\n"
        "    sys.argv[0] = re.sub(r'(-script\\.pyw|\\.exe)?$', '', sys.argv[0])\n"
        "    sys.exit(main())\n"
    ).encode()
    modern = (
        "#!" + str(python) + "\n"
        "import sys\nfrom " + module + " import main\n"
        "if __name__ == '__main__':\n"
        "    if sys.argv[0].endswith('.exe'):\n"
        "        sys.argv[0] = sys.argv[0][:-4]\n"
        "    sys.exit(main())\n"
    ).encode()
    # Exact pip 26.2.2 wrapper observed in independent CPython 3.13 CI.
    removesuffix = (
        "#!" + str(python) + "\n"
        "import sys\nfrom " + module + " import main\n"
        "if __name__ == '__main__':\n"
        "    sys.argv[0] = sys.argv[0].removesuffix('.exe')\n"
        "    sys.exit(main())\n"
    ).encode()
    check(raw in (expected, modern, removesuffix), "launcher interpreter or entry point differs")
    return digest(raw)


def verify_effective(name, props, argv, unit_sha, user):
    """Strictly selected fragment; reject overrides rather than interpret them."""
    check(props.get("LoadState") == "loaded" and props.get("NeedDaemonReload") == "no",
          "unit absent or manager configuration stale")
    check(props.get("DropInPaths") == "", "unreviewed effective drop-ins")
    fragment = Path(props.get("FragmentPath", ""))
    check(fragment.is_absolute() and fragment.name == name, "unexpected fragment")
    check(digest(protected_file(fragment)) == unit_sha, "effective fragment bytes differ")
    if argv is None:
        return
    check(props.get("User") == user and props.get("Group") == user, "effective service account differs")
    check(props.get("Environment") == "" and props.get("EnvironmentFiles") == ""
          and props.get("PassEnvironment") == "", "unreviewed service environment")
    check(props.get("WorkingDirectory") in ("", "/"), "unreviewed working directory")
    check(all(not props.get(k) for k in ("ExecStartPre", "ExecStartPost", "ExecCondition", "ExecStop", "ExecStopPost",
          "RootDirectory", "RootImage", "BindPaths", "BindReadOnlyPaths")), "unexpected execution or mount override")
    # systemctl show renders one ExecStart as a structured record; require the
    # exact path and argv, and refuse extra command records or special flags.
    rendered = props.get("ExecStart", "")
    prefix = "{ path=" + argv[0] + " ; argv[]=" + " ".join(argv) + " ; "
    check(rendered.startswith(prefix) and rendered.count("{") == rendered.count("}") == 1
          and "ignore_errors=no" in rendered, "effective ExecStart differs")


def show(unit):
    names = ("LoadState","NeedDaemonReload","DropInPaths","FragmentPath","ExecStart","User","Group",
             "Environment","EnvironmentFiles","PassEnvironment","WorkingDirectory","ExecStartPre",
             "ExecStartPost","ExecCondition","ExecStop","ExecStopPost","RootDirectory","RootImage",
             "BindPaths","BindReadOnlyPaths")
    result = subprocess.run(["/usr/bin/systemctl","show","--no-pager","--all",
                             *["-p"+x for x in names],unit], check=True,
                            capture_output=True,text=True,timeout=15,
                            env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
    return dict(line.split("=",1) for line in result.stdout.splitlines() if "=" in line)


def verify_distribution(name, approved_record):
    selected = [d for d in md.distributions() if d.metadata.get("Name","").lower().replace("_","-") == name]
    check(len(selected) == 1, "missing or ambiguous companion distribution")
    d = selected[0]
    rows = list(d.files or ())
    record = [e for e in rows if str(e).endswith(".dist-info/RECORD")]
    check(len(record) == 1, "missing unique installed RECORD")
    record_path = Path(d.locate_file(record[0])).absolute()
    check(digest(protected_file(record_path)) == approved_record, "companion RECORD differs from independent approval")
    observed = {}
    for e in rows:
        p = Path(os.path.abspath(d.locate_file(e)))
        check(p not in observed, "duplicate RECORD member")
        raw = protected_file(p)
        if e == record[0]:
            check(e.hash is None and e.size is None, "invalid RECORD self entry")
        else:
            check(e.hash is not None and e.hash.mode == "sha256"
                  and e.hash.value == profile._record_sha256(raw)
                  and e.size == len(raw), "companion RECORD member differs or is unhashed")
        observed[p] = digest(raw)
    return d, observed


def verify(policy, *, show_unit=show):
    check(os.geteuid() == 0 and sys.flags.isolated and sys.dont_write_bytecode,
          "run as root under selected Python -I -B")
    python = Path(policy["python"])
    check(python.is_absolute() and str(python) == sys.executable,
          "running interpreter differs from exact selected command path")
    # Do not collapse two venv paths to the same underlying OS executable.
    check(digest(protected_file(python.resolve(strict=True))) == policy["python_sha256"],
          "interpreter bytes differ")
    profile._protected_ancestry(python.parent, Path("/"))
    check(python.lstat().st_uid == 0, "interpreter path not root-owned")
    check(list(sys.path) == policy["sys_path"], "actual import search path differs from independent selection")
    check(str(Path(sys.prefix)) == policy["python_prefix"], "interpreter prefix differs")
    for entry in sys.path:
        p = Path(entry)
        check(p.is_absolute(), "relative import search path")
        if p.exists():
            profile._protected_ancestry(p, Path("/"))
        else:
            profile._protected_ancestry(p.parent, Path("/"))
    check(set(policy["records"]) == COMPANIONS, "exact three companion RECORD approvals required")
    check(set(policy["units"]) == set(SERVICES) | set(SOCKETS), "complete selected unit approval required")
    check(set(policy["launchers"]) == {v[0] for v in SERVICES.values()}, "complete launcher approval required")
    # Isolated mode ignores PYTHON* and user site, but the ELF loader does not.
    manager = subprocess.run(["/usr/bin/systemctl","show-environment"],check=True,
                             capture_output=True,text=True,timeout=15,
                             env={"PATH":"/usr/bin:/bin","LC_ALL":"C"}).stdout
    check(not any(line.startswith(("LD_", "GLIBC_TUNABLES=")) for line in manager.splitlines()),
          "unreviewed loader environment")
    installed = {n: verify_distribution(n, policy["records"][n]) for n in sorted(COMPANIONS)}
    check(installed["host-install"][0].version == "0.14.9"
          and installed["host-identify"][0].version == "0.3.5", "companion version mismatch")
    consumer = profile.verify_installed(python_executable=str(python), retained=True)
    all_paths = set()
    for _, members in installed.values():
        check(not all_paths.intersection(members), "overlapping wheel ownership")
        all_paths.update(members)
    for name in COMPANIONS:
        d, members = installed[name]
        package = Path(d.locate_file("zog/" + name.replace("-", "_")))
        for file in package.rglob("*"):
            check(not file.is_symlink(), "redirected companion package member")
            if file.is_file():
                check(file in members, "unrecorded companion package member")
    # Compare the actual import origins, not merely distribution-relative paths.
    for module, info in consumer["modules"].items():
        spec = importlib.util.find_spec(module)
        check(spec is not None and spec.origin == info["origin"], "host-discover import shadows approved wheel")
    for name in ("host-install","host-identify"):
        d, members = installed[name]
        package = "zog." + name.replace("-", "_")
        for p in members:
            parts = p.parts
            if "zog" not in parts or p.suffix != ".py":
                continue
            i = parts.index("zog")
            module = ".".join(parts[i:-1] + (() if p.name == "__init__.py" else (p.stem,)))
            if not (module == package or module.startswith(package+".")):
                continue
            spec = importlib.util.find_spec(module)
            check(spec is not None and spec.origin == str(p), "companion import shadows approved wheel")
    results = {}
    for name, (launcher, distribution, module, args, user) in SERVICES.items():
        path = Path(policy["executable_directory"]) / launcher
        launcher_sha = verify_launcher(path, python, module, policy["launchers"][launcher])
        d, members = installed[distribution]
        check(members.get(path) == launcher_sha, "launcher not in selected wheel RECORD")
        check(any(e.group == "console_scripts" and e.name == launcher and e.value == module+":main"
                  for e in d.entry_points), "selected wheel entry point differs")
        spec = importlib.util.find_spec(module)
        check(spec is not None and Path(spec.origin) in members, "entry point import outside selected wheel")
        argv = [str(python), "-I", "-B", str(path), *args]
        verify_effective(name, show_unit(name), argv, policy["units"][name], user)
        results[name] = {"argv":argv,"launcher_sha256":launcher_sha,"module_origin":spec.origin}
    for name in SOCKETS:
        verify_effective(name, show_unit(name), None, policy["units"][name], None)
    # Re-read manager state after import/record verification, refusing drift.
    for name, (launcher, distribution, module, args, user) in SERVICES.items():
        verify_effective(name, show_unit(name), results[name]["argv"], policy["units"][name], user)
    for name in SOCKETS:
        verify_effective(name, show_unit(name), None, policy["units"][name], None)
    return {"schema":"zog-retained-service-launch-attestation-v1",
            "services":results,"station_approval_authorized":False,"native_activation_authorized":False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--policy-sha256", required=True)
    args = parser.parse_args()
    raw = protected_file(args.policy)
    check(digest(raw) == args.policy_sha256, "policy differs from independent selection")
    print(json.dumps(verify(json.loads(raw)), sort_keys=True))


if __name__ == "__main__":
    main()
