"""Root-only explicit native adapter; no service start or automatic migration.

The independently selected maintenance owner must establish persistent fences,
canonical accounts and the exact STATE backing before running this command.
It publishes the approved final configuration/layout and calls the retained
transfer engine. Rollback restores identity, not external account/unit state.
"""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess

from . import retained_managed_identity as r
from . import retained_migration_executor as executor
from .state_contract import CONFIG, canonical, digest, require
from .state_inspect import (VerifiedState, _mount, accounts_match, directory,
                            load_configuration, metadata)
from .state_io import ensure_directory, lock, publish, raw
from .state_provision import ensure_directory_mountpoint, prepare_tree, prepared_layout, layout_record

SELECTION_ROOT = "/var/lib/zog-host-install/retained-managed-selection"
SOURCE_PARENT = "/var/lib/host-discover"
UNITS = ("host-discover.service", "host-discover-beacon.service")
PROPERTIES = ("Id", "LoadState", "ActiveState", "SubState", "Job", "MainPID", "ControlPID")


def check(ok, detail):
    require(ok, "retained-migration-native", detail)


def protected_directory(path, final_mode=None):
    for p in reversed((Path(path), *Path(path).parents)):
        fd = directory(str(p))
        try:
            s = os.fstat(fd)
            check((s.st_uid, s.st_gid) == (0, 0) and not s.st_mode & 0o022,
                  "unsafe protected path ancestry")
        finally:
            os.close(fd)
    fd = directory(path)
    try:
        if final_mode is not None:
            metadata(fd, 0, 0, final_mode)
        return fd
    except BaseException:
        os.close(fd)
        raise


def manager_fence(units=UNITS):
    """Persistent mask, exact inactive/dead service state and no queued jobs."""
    protected = protected_directory("/etc/systemd/system")
    os.close(protected)
    for unit in units:
        mask = Path("/etc/systemd/system") / unit
        st = mask.lstat()
        check(stat.S_ISLNK(st.st_mode) and st.st_uid == 0 and st.st_gid == 0
              and os.readlink(mask) == "/dev/null", "persistent service mask required: " + unit)
        p = subprocess.run(["/usr/bin/systemctl", "--no-pager", "--all", "show",
                            "--property=" + ",".join(PROPERTIES), unit],
                           stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           timeout=10, check=False,
                           env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        check(p.returncode == 0, "service manager inspection failed")
        verify_manager_state(unit, p.stdout)


def verify_manager_state(unit, output):
    rows = [line.split("=", 1) for line in output.splitlines()]
    check(all(len(row) == 2 for row in rows) and len(rows) == len(PROPERTIES),
          "invalid service manager response")
    values = dict(rows)
    check(set(values) == set(PROPERTIES)
          and values["Id"] == unit and values["LoadState"] == "masked"
          and values["ActiveState"] == "inactive" and values["SubState"] == "dead"
          and values["Job"] in ("", "0") and values["MainPID"] == "0"
          and values["ControlPID"] == "0", "service is not persistently fenced and stopped")


def no_identity_processes(owners):
    """Reject any live process of either selected service identity."""
    uids, gids = {x[0] for x in owners}, {x[1] for x in owners}
    for p in Path("/proc").iterdir():
        if not p.name.isdecimal():
            continue
        try:
            status = (p / "status").read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue
        info = {}
        for line in status.splitlines():
            if line.startswith(("Uid:", "Gid:")):
                k, v = line.split(":", 1)
                info[k] = {int(x) for x in v.split()}
        check(set(info) == {"Uid", "Gid"}, "process credentials unavailable")
        check(not info["Uid"] & uids and not info["Gid"] & gids,
              "selected identity account has an existing process")


def _open(parent, name):
    return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                   os.O_CLOEXEC, dir_fd=parent)


def _publish_config(bundle, pin, selection, approved):
    """Create-only final configuration. Existing unrelated bytes refuse."""
    with ExitStack() as stack:
        parent = protected_directory("/etc")
        stack.callback(os.close, parent)
        for name in ("zog", "host-install"):
            parent = ensure_directory(parent, name, 0, 0, 0o755)
            stack.callback(os.close, parent)
        values = {"accounts.json":bundle["accounts"], "installation.json":bundle["installation"],
                  "bootstrap.json":bundle["bootstrap"], "managed-station-binding.json":pin,
                  "managed-retained-selection.json":{"schema":1,
                      "kind":"zog-managed-retained-selection",
                      "migration_id":selection["migration_id"],"plan_sha256":approved}}
        for name, value in values.items():
            expected = canonical(value)
            before = raw(parent, name, mode=0o444, links=(1,2))
            pending = raw(parent, ".pending." + name, mode=0o444, links=(1,2))
            check((before is None or before == expected)
                  and (pending is None or pending == expected
                       or (before is None and expected.startswith(pending))),
                  "existing canonical configuration differs: " + name)
        # Any independently pinned CA must already be provisioned by the
        # native owner. Never infer CA authority from the retained key store.
        for reg in bundle["bootstrap"]["registries"]:
            if reg["ca"] is not None:
                ca = protected_directory(CONFIG + "/ca", 0o755)
                try:
                    data = raw(ca, reg["registry_id"] + ".pem", mode=0o444)
                    check(data is not None and hashlib.sha256(data).hexdigest() == reg["ca"]["sha256"],
                          "selected CA unavailable")
                finally:
                    os.close(ca)
        for name in ("accounts.json", "installation.json", "managed-station-binding.json",
                     "managed-retained-selection.json", "bootstrap.json"):
            publish(parent, name, canonical(values[name]), 0o444, resume_prefix=True)
        check(load_configuration() == bundle, "published canonical configuration differs")


def native(approved, *, rollback=False):
    check(os.geteuid() == 0 and os.getegid() == 0, "root installer required")
    with ExitStack() as stack:
        selection_dir = protected_directory(SELECTION_ROOT, 0o700)
        stack.callback(os.close, selection_dir)
        stack.enter_context(lock(selection_dir, "native.lock"))
        plan_fd, bundle_fd, station_fd = [_open(selection_dir, n) for n in
                                          ("plan.json","bundle.json","station.json")]
        for fd in (plan_fd,bundle_fd,station_fd):
            stack.callback(os.close, fd)
        plan, bundle, pin = (r._root_record(plan_fd), r._root_record(bundle_fd),
                             r._root_record(station_fd, 0o444))
        pub = r._plan(plan, r._binding(bundle, pin), approved)
        old = (plan["source"]["uid"],plan["source"]["gid"])
        owners = {old, executor.FINAL}
        check(min(old) > 0, "original identity must be non-root")
        def fence():
            manager_fence()
            no_identity_processes(owners)
        fence()
        accounts_match()  # Account transition belongs to the approved maintenance owner.
        source_ancestor = protected_directory("/var/lib")
        stack.callback(os.close, source_ancestor)
        source = os.open("host-discover", os.O_RDONLY | os.O_DIRECTORY |
                         os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=source_ancestor)
        stack.callback(os.close, source)
        s = os.fstat(source)
        check((s.st_uid,s.st_gid) in ((0,0),old,executor.FINAL)
              and not s.st_mode & 0o022 and s.st_dev == os.fstat(selection_dir).st_dev
              == plan["source"]["identity_inode"][0], "original custody filesystem/parent differs")
        mount = _mount(bundle)
        if bundle["marker"]["kind"] == "zog-state-directory":
            root = directory("/")
            try:
                ensure_directory_mountpoint(root)
            finally:
                os.close(root)
        state = directory("/state")
        context = stack.enter_context(VerifiedState(bundle,state,mount))
        metadata(state,0,0,0o755)
        context.recheck()
        # Before first configuration/layout mutation, prove the still present
        # original source. On retry after move, require existing exact config
        # and prepared layout instead; no implicit new setup.
        original = executor._open_dir(source,"identity")
        if original is not None:
            stack.callback(os.close,original)
            check(executor._observed(original,plan,old) == plan["source"], "original witness differs")
            proof = executor._proof(original,plan_fd,plan,approved,"source")
            r._verify_proof(pub,proof,"source",approved,None,plan["source"])
        else:
            check(load_configuration() == bundle, "missing original and committed configuration")
            prepared_layout(context)
        fence()
        if not rollback:
            prepare_tree(context,bundle["bootstrap"]["state"]["state_volume_id"],
                         _verified_migration_stage=True)
            fence()
            _publish_config(bundle,pin,plan,approved)
        else:
            check(load_configuration() == bundle, "rollback requires selected canonical configuration")
            prepared_layout(context)

        def installed():
            accounts_match()
            check(load_configuration() == bundle, "configuration changed")
            cfg = protected_directory(CONFIG,0o755)
            try:
                check(raw(cfg,"managed-station-binding.json",mode=0o444) == canonical(pin)
                      and raw(cfg,"managed-retained-selection.json",mode=0o444) ==
                      canonical({"schema":1,"kind":"zog-managed-retained-selection",
                                 "migration_id":plan["migration_id"],"plan_sha256":approved}),
                      "station/plan selection changed")
            finally:
                os.close(cfg)
            context.recheck()
            prepared_layout(context)
            check(raw(context.fd,".zog-state.json",mode=0o444) == canonical(bundle["marker"])
                  and raw(context.fd,".zog-preparation.json",mode=0o444) ==
                      layout_record(bundle,"zog-state-preparation"), "STATE marker/preparation differs")
            with ExitStack() as custody:
                installer = os.open("host-install", os.O_RDONLY | os.O_DIRECTORY |
                                    os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=context.fd)
                custody.callback(os.close,installer)
                metadata(installer,0,0,0o755)
                records = os.open("installations",os.O_RDONLY | os.O_DIRECTORY |
                                  os.O_NOFOLLOW | os.O_CLOEXEC,dir_fd=installer)
                custody.callback(os.close,records)
                metadata(records,0,0,0o755)
                check(os.fstat(installer).st_dev == os.fstat(records).st_dev ==
                      os.fstat(context.fd).st_dev, "nested installation record mount")
                check(raw(records,bundle["installation"]["record_id"]+".json",mode=0o444) ==
                      canonical(bundle["installation"]), "STATE installation record differs")
                for path, fd in ((SOURCE_PARENT,source),(SELECTION_ROOT,selection_dir)):
                    named = directory(path)
                    try:
                        check(r.inode(os.fstat(named)) == r.inode(os.fstat(fd)),
                              "selected source or custody path replaced")
                    finally:
                        os.close(named)
            context.recheck()
        return executor.execute(context,source,selection_dir,plan_fd,station_fd,
                                approved_plan_sha256=approved,verify_fenced=fence,
                                verify_installation=installed,rollback=rollback)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--apply",action="store_true")
    action.add_argument("--rollback",action="store_true")
    parser.add_argument("--approved-plan-sha256",required=True)
    args = parser.parse_args(argv)
    # Ensure exact private staging modes on the native single-threaded command.
    os.umask(0o022)
    print(json.dumps(native(args.approved_plan_sha256,rollback=args.rollback),sort_keys=True))
    return 0
