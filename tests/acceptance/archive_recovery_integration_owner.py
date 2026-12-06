"""Two actual restricted supervisor invocations on disposable hosted CI.

The root fixture owner prepares synthetic authority, one original credential
delivery, fresh signer state and independently measured per-process grants.
No production activation, retained binding, live provider or project Host.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = Path("/var/lib/zog-archive-recovery-integration-runtime")
FAULT_ROOT = Path("/var/lib/zog-archive-recovery-integration-faults")
STATE = Path("/var/lib/zog-archive-recovery-integration-state")
APPROVAL = Path("/etc/zog/archive-recovery")
UNIT = Path("/etc/systemd/system/zog-archive-ack-recovery.service")
SERVICE = UNIT.name
APP_SERVICE = "zog-archive-recovery-integration-app.service"
DENIAL_UNITS = [Path("/etc/systemd/system/zog-archive-fixture-unrelated-" + name + ".service")
                for name in ("root", "app")]


class FixtureFailure(RuntimeError):
    pass


def need(condition, reason):
    if not condition:
        raise FixtureFailure(reason)


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def output(*args):
    return run(*args, stdout=subprocess.PIPE).stdout


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_once(path, raw, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        remaining = memoryview(raw)
        while remaining:
            count = os.write(fd, remaining)
            need(count > 0, "short fixture write")
            remaining = remaining[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def manager(*keys, service=SERVICE):
    value = output("/usr/bin/systemctl", "--no-pager", "--all", "show",
                   "--property=" + ",".join(keys), service)
    result = {}
    for line in value.splitlines():
        key, separator, body = line.partition("=")
        need(separator and key not in result, "invalid fixture manager output")
        result[key] = body
    need(set(result) == set(keys), "incomplete fixture manager output")
    return result


def selected_backing(supervisor, pid):
    # Open the actual selected process's view; mount IDs are per namespace.
    path = Path(f"/proc/{pid}/root") / str(STATE).lstrip("/")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        mount = supervisor.mount_id(fd)
        rows = [line.split() for line in Path(f"/proc/{pid}/mountinfo").read_text().splitlines()
                if line.split()[0] == str(mount)]
        need(len(rows) == 1, "selected STATE mount unavailable")
        row = rows[0]
        separator = row.index("-")
        origin = STATE.stat()
        need(supervisor.identity(fd) == [origin.st_dev, origin.st_ino] and
             "rw" in row[5].split(",") and "rw" in row[separator + 3].split(","),
             "selected STATE is not the original writable fixture mount")
        return dict(identity=supervisor.identity(fd), mount_id=mount,
                    mount_root=row[3], source=row[separator + 2],
                    fstype=row[separator + 1], major_minor=row[2],
                    boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip())
    finally:
        os.close(fd)


def observe_process(supervisor, pid, argv):
    """Independent parent observation in the selected child's actual view."""
    first = supervisor.proc_identity(pid)
    base = Path(f"/proc/{pid}")
    status = dict(line.split(":", 1) for line in (base / "status").read_text().splitlines()
                  if ":" in line)
    expected_argv = b"\0".join(os.fsencode(part) for part in argv) + b"\0"
    need((base / "cmdline").read_bytes() == expected_argv,
         "selected bootstrap arguments differ")
    capabilities = {key: status[key].strip() for key in
                    ("CapEff", "CapPrm", "CapBnd", "CapAmb", "CapInh")}
    need(all(int(value, 16) == (2 if key in ("CapEff", "CapPrm", "CapBnd") else 0)
             for key, value in capabilities.items()), "selected capabilities differ")
    core = re.search(r"^Max core file size\s+(\S+)\s+(\S+)\s+", (base / "limits").read_text(), re.M)
    need(core is not None and core.groups() == ("0", "0"), "selected core limits differ")
    namespaces = {}
    for kind in ("mnt", "net"):
        namespaces["host_" + kind] = os.readlink("/proc/1/ns/" + kind)
        namespaces["selected_" + kind] = os.readlink(base / "ns" / kind)
        need(namespaces["host_" + kind] != namespaces["selected_" + kind],
             "selected namespace is not private")
    interfaces = sorted(line.split(":")[0].strip()
                        for line in (base / "net/dev").read_text().splitlines()[2:])
    groups = [int(value) for value in status["Groups"].split()]
    need(first["uid"] == first["gid"] == [0, 0, 0, 0] and set(groups) <= {0}
         and interfaces == ["lo"] and status["NoNewPrivs"].strip() == "1"
         and status["Seccomp"].strip() == "2", "actual restricted process constraints unavailable")
    need(supervisor.proc_identity(pid) == first, "selected process changed during observation")
    process = {key: first[key] for key in
               ("pid", "starttime", "boot_id", "invocation_id", "cgroup",
                "executable", "executable_sha256", "cmdline_sha256")}
    process.update(uid=0, gid=0, groups=groups,
                   mount_ns=namespaces["selected_mnt"], network_ns=namespaces["selected_net"],
                   interfaces=interfaces, capabilities=capabilities,
                   no_new_privs=status["NoNewPrivs"].strip(), seccomp=status["Seccomp"].strip(),
                   core_limit=[0, 0], isolated=True)
    # Isolated flags follow from the exact fixed interpreter argv above; all
    # process facts, including seccomp, are observed rather than fabricated.
    return process, namespaces


def start_waiting(supervisor, argv):
    run("systemctl", "start", "--no-block", SERVICE)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        values = manager(*supervisor.MANAGER_KEYS)
        pid = int(values["MainPID"])
        if pid:
            try:
                process, namespaces = observe_process(supervisor, pid, argv)
            except (OSError, supervisor.Hold, FixtureFailure):
                pass
            else:
                if values["InvocationID"] == process["invocation_id"]:
                    return process, namespaces, values
        time.sleep(.025)
    raise FixtureFailure("selected bootstrap did not reach its bounded rendezvous")


def finished(*, timeout=940):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        values = manager("ActiveState", "Result", "ExecMainStatus")
        if values["ActiveState"] in ("inactive", "failed"):
            return values
        time.sleep(.05)
    raise FixtureFailure("selected service did not terminate")


def invocation_log(invocation_id):
    return output("journalctl", "_SYSTEMD_INVOCATION_ID=" + invocation_id,
                  "--no-pager", "-o", "cat")


def clear_selection():
    for name in ("selection.sha256", "selection.json", "fixture-interruption.json"):
        (APPROVAL / name).unlink(missing_ok=True)


def reset_failed_if_needed():
    """An inactive unit may already have been garbage-collected by PID1."""
    state = manager("LoadState", "ActiveState", "MainPID")
    need(state["MainPID"] == "0" and state["ActiveState"] in ("inactive", "failed"),
         "cannot reset a running recovery unit")
    need(state["LoadState"] in ("loaded", "not-found"), "recovery unit load state differs")
    if state["ActiveState"] == "failed":
        need(state["LoadState"] == "loaded", "failed recovery unit is not loaded")
        run("systemctl", "reset-failed", SERVICE)
        after = manager("LoadState", "ActiveState", "MainPID")
        need(after["MainPID"] == "0" and after["ActiveState"] == "inactive"
             and after["LoadState"] in ("loaded", "not-found"),
             "recovery unit did not leave its failed state")


def stop_if_running(service):
    state = manager("LoadState", "ActiveState", "MainPID", service=service)
    if state["MainPID"] == "0" and state["ActiveState"] in ("inactive", "failed"):
        return
    need(state["LoadState"] == "loaded", "running fixture unit is not loaded")
    run("systemctl", "stop", service)
    after = manager("LoadState", "ActiveState", "MainPID", service=service)
    need(after["MainPID"] == "0" and after["ActiveState"] in ("inactive", "failed"),
         "fixture unit still running during cleanup")


def assert_recovery_stopped():
    state = manager("MainPID", "ActiveState")
    need(state["MainPID"] == "0" and state["ActiveState"] in ("inactive", "failed"),
         "recovery process still running during fault setup or restoration")


def quote(part):
    need(not any(character in part for character in "\n\r\0"), "invalid service argument")
    return '"' + part.replace("\\", "\\\\").replace('"', '\\"') + '"'


def refuse_altered_role(supervisor, staged):
    """Deliberately alter a new disposable runtime before any selection exists."""
    suffix = "/zog/host_install/archive_ack_recovery_role.py"
    path, = [Path(value) for value in staged["runtime"] if value.endswith(suffix)]
    original = path.read_bytes()
    candidate = dict(staged["runtime"])
    try:
        run("mount", "-o", "remount,rw,nosuid,nodev", str(ROOT))
        path.write_bytes(original + b"\n# unreviewed disposable fixture substitution\n")
        candidate[str(path)] = sha(path)
        run("mount", "-o", "remount,ro,nosuid,nodev", str(ROOT))
        supervisor.verify_runtime(candidate, staged["runtime_roots"])
        try:
            supervisor.verify_companions(candidate)
        except supervisor.Hold as error:
            need(str(error) == "reviewed companion bytes differ", "unexpected substituted-source refusal")
        else:
            raise FixtureFailure("rehashed substituted role was accepted")
    finally:
        run("mount", "-o", "remount,rw,nosuid,nodev", str(ROOT))
        path.write_bytes(original)
        run("mount", "-o", "remount,ro,nosuid,nodev", str(ROOT))
    need(sha(path) == staged["runtime"][str(path)], "original runtime bytes not restored")
    supervisor.verify_runtime(staged["runtime"], staged["runtime_roots"])
    supervisor.verify_companions(staged["runtime"])
    print("ZOG_ARCHIVE_REHASHED_ROLE_REFUSED before original delivery or approval", flush=True)


def refuse_key_access(staged, recovery_pid):
    key = STATE / "signer/signer-key.raw"
    key_before = (key.stat().st_ino, sha(key))
    nobody = pwd.getpwnam("nobody")
    created = []
    try:
        for unit, user, group in zip(DENIAL_UNITS, ("root", "nobody"), ("root", str(nobody.pw_gid))):
            argv = staged["launch_prefix"] + [str(ROOT / "key_probe.py"), str(recovery_pid)]
            text = "\n".join([
                "[Unit]", "Description=Disposable archive unrelated role key refusal", "[Service]",
                "Type=oneshot", "User=" + user, "Group=" + group,
                "ExecStart=" + " ".join(quote(part) for part in argv),
                "Environment=LC_ALL=C LANG=C", "CapabilityBoundingSet=", "NoNewPrivileges=yes",
                "PrivateMounts=yes", "PrivateNetwork=yes", "PrivateDevices=yes", "ProtectSystem=strict",
                "ProtectHome=yes", "RestrictNamespaces=yes", "InaccessiblePaths=" + str(STATE),
                "TemporaryFileSystem=/proc:ro /run:ro", "StandardOutput=journal", "StandardError=journal", ""])
            write_once(unit, text.encode(), 0o644)
            created.append(unit)
        run("systemctl", "daemon-reload")
        for unit in created:
            result = subprocess.run(["systemctl", "start", unit.name], check=False)
            log = output("journalctl", "-u", unit.name, "--no-pager", "-o", "cat")
            need(result.returncode == 0 and "ZOG_ARCHIVE_ORIGINAL_KEY_ACCESS_REFUSED" in log,
                 "unrelated fixture role did not prove key refusal: " + log)
        need((key.stat().st_ino, sha(key)) == key_before and not (STATE / "foreign-write").exists(),
             "unrelated fixture role altered protected state")
        print("ZOG_ARCHIVE_UNRELATED_KEY_ROLES_REFUSED root,nobody", flush=True)
    finally:
        for unit in created:
            subprocess.run(["systemctl", "stop", unit.name], check=False)
            unit.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=False)


def prepare_journals(supervisor, delivery):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption
    from zog.host_install import archive_ack_recovery as journal
    from zog.host_install import archive_provider_receiver as receiver
    from zog.host_install.archive_state_lock_custody import StateLockCustody, identity
    signer_module = load_module("fixture_archive_signer", ROOT / "archive_provider_signer_journal.py")
    owner_path, app_lock = delivery["owner_path"], delivery["app_lock"]
    paths = {str(path) for leaf in (owner_path, app_lock) for path in (leaf, *leaf.parents)}
    state_pin = dict(schema=1, state=str(STATE), backend="partition", owner=str(owner_path),
                     app_lock=str(app_lock), app_uid=app_lock.stat().st_uid,
                     app_gid=app_lock.stat().st_gid,
                     identities={path: identity(os.lstat(path)) for path in paths})
    original_backing = selected_backing(supervisor, os.getpid())
    def backing():
        supervisor.backing(STATE, original_backing)
    custody = StateLockCustody(state_pin, journal.digest(state_pin), verify_backing=backing)
    signer_path = STATE / "signer"
    signer_path.mkdir(mode=0o700)
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key = signer_path / signer_module.KEY
    write_once(key, private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
    del private
    signer_lock = signer_path / signer_module.LOCK
    write_once(signer_lock, b"")
    signer_pin = dict(schema=signer_module.PIN_SCHEMA, directory=str(signer_path),
                      root=signer_module.identity(signer_path.stat()), state=str(STATE),
                      state_identity=signer_module.identity(STATE.stat()), backend="partition",
                      key=signer_module.identity(key.stat()), lock=signer_module.identity(signer_lock.stat()),
                      attester_sha256=hashlib.sha256(public).hexdigest(),
                      original_transfer_sha256=signer_module.digest(delivery["original_evidence"]["transfer"]))
    def signer_custody(**fds):
        mid = supervisor.backing(STATE, original_backing, held=fds["state_fd"])
        for name in ("directory_fd", "lock_fd", "key_fd", "member_fd"):
            if fds[name] is not None:
                need(supervisor.mount_id(fds[name]) == mid, "fixture signer backing differs")
    signer = signer_module.SignerJournal(signer_path, signer_pin, journal.digest(signer_pin),
                                         public_key=public, verify_custody=signer_custody)
    signer.initialize_fresh(verify_unused_key=lambda: need(
        not (signer_path / signer_module.NAME).exists(), "fresh signer already has history"))
    def inode(path):
        st = path.stat()
        return [st.st_dev, st.st_ino]
    owner_pin = dict(schema=1, root=inode(owner_path), lock=inode(owner_path / "archive-provider.lock"),
                     marker=inode(owner_path / "archive-provider-lock-identity.json"),
                     original_evidence_sha256=journal.digest(delivery["original_evidence"]),
                     attester_sha256=hashlib.sha256(public).hexdigest())
    def no_setup_attestation(*_):
        raise FixtureFailure("fixture preparation must not attest or sign")
    observation = journal.ObservationJournal(receiver.OfflineArchiveReceiver(owner_path, enabled=True),
        owner_pin, attester_public_key=public, verify_custody=backing,
        verify_live=no_setup_attestation, custody=custody)
    observation.initialize_fresh(verify_unused_signer=lambda: need(
        signer.inspect()["high_water"] == 0 and not signer.inspect()["events"],
        "fresh signer is not unused"))
    for name, value in (("original-request.json", delivery["request"]),
                        ("original-delivery.json", delivery["signed_delivery"])):
        need(supervisor.read_file(owner_path / name, private=True) == supervisor.canonical(value),
             "original owner envelope differs; never reconstruct or rewrite")
    for name, value in (("selected-authority.json", delivery["authority"]["signed_authorization"]),
                        ("selected-policy.json", delivery["policy"])):
        write_once(owner_path / name, supervisor.canonical(value))
    return dict(owner_pin=owner_pin, state_pin=state_pin, signer_pin=signer_pin,
                public_key=public.hex(), observation=observation, signer=signer,
                original_backing=original_backing)


def selection(supervisor, staged, argv, delivery, prepared, process, namespaces, values,
              *, wrong_backing=False, mutate=None, interruption=None):
    from zog.host_install import archive_ack_recovery_role as role
    role_grant = dict(schema=role.SCHEMA, entrypoint=role.ENTRYPOINT, process=process,
                      namespaces=namespaces, runtime=staged["runtime"], unit_sha256=sha(UNIT),
                      owner_pin_sha256=supervisor.digest(prepared["owner_pin"]),
                      state_pin_sha256=supervisor.digest(prepared["state_pin"]),
                      signer_pin_sha256=supervisor.digest(prepared["signer_pin"]),
                      public_key_sha256=hashlib.sha256(bytes.fromhex(prepared["public_key"])).hexdigest(),
                      original_delivery_sha256=supervisor.digest(delivery["signed_delivery"]),
                      original_request_sha256=supervisor.digest(delivery["request"]),
                      policy_sha256=supervisor.digest(delivery["policy"]),
                      authority_sha256=supervisor.digest(delivery["authority"]["signed_authorization"]),
                      original_receipt_pin_sha256=(supervisor.digest(delivery["receipt_pin"])
                          if delivery["receipt_pin"] is not None else "0" * 64),
                      receipt_sha256=delivery["receipt_sha256"] or "0" * 64,
                      expires_at=int(time.time()) + 900)
    # Zero receipt commitments are deliberate invalid inputs only for the
    # missing-publication negative. No original pin is fabricated or written.
    selected = dict(schema=supervisor.SCHEMA, grant=role_grant,
                    runtime_roots=staged["runtime_roots"], unit=str(UNIT), manager=values,
                    systemctl_sha256=sha("/usr/bin/systemctl"),
                    backing=selected_backing(supervisor, process["pid"]),
                    owner_pin=prepared["owner_pin"], state_pin=prepared["state_pin"],
                    signer_pin=prepared["signer_pin"], public_key=prepared["public_key"],
                    policy=delivery["policy"], authority=delivery["authority"],
                    authority_file=str(delivery["owner_path"] / "selected-authority.json"),
                    policy_file=str(delivery["owner_path"] / "selected-policy.json"),
                    request_file=str(delivery["owner_path"] / "original-request.json"),
                    delivery_file=str(delivery["owner_path"] / "original-delivery.json"))
    if wrong_backing:
        selected["backing"]["identity"][1] += 1
    supervisor.verify_manager(str(UNIT), process, values, selected["systemctl_sha256"], str(STATE))
    need(observe_process(supervisor, process["pid"], argv) == (process, namespaces),
         "selected process changed before grant publication")
    if mutate is not None:
        # This is trusted fixture fault injection after normal independent
        # observation. Production dispatch still verifies the complete newly
        # approved record against the actual process and manager.
        selected = mutate(selected)
    write_once(APPROVAL / "selection.json", supervisor.canonical(selected))
    digest = supervisor.digest(selected)
    if interruption is not None:
        write_once(APPROVAL / "fixture-interruption.json", supervisor.canonical(dict(
            schema="zog-archive-fixture-interruption-v1", case=interruption,
            pid=process["pid"], invocation_id=process["invocation_id"], selection_sha256=digest)))
    write_once(APPROVAL / "selection.sha256", digest.encode("ascii"))
    return selected, digest


def counts(prepared, delivery, expected):
    signed, observed = prepared["signer"].inspect(), prepared["observation"].inspect()
    need(signed["high_water"] == observed["last_accepted"] == observed["accepted_count"] == expected,
         "actual signer or accepted observation count differs")
    need(observed["retired_count"] == 0 and observed["pending_nonce"] is None,
         "unexpected pending or retired challenge")
    need([event["sequence"] for event in signed["events"]] == list(range(1, expected + 1))
         and all(event["signed"] for event in signed["events"]), "signed sequences differ")
    nonces = [event["nonce"] for event in signed["events"]]
    need(len(set(nonces)) == expected and delivery["delivery_count"] == 1,
         "nonce reuse or extra original delivery")
    owner = json.loads((delivery["owner_path"] / "archive-provider-ledger.json").read_bytes())
    rows = owner["canonical"]["requests"]
    need(len(rows) == 1 and rows[0]["request_id"] == delivery["request"]["request_id"]
         and rows[0]["delivery_id"] == delivery["signed_delivery"]["delivery"]["delivery_id"],
         "original owner request or delivery changed")
    return nonces


def app_snapshot(delivery):
    return {str(path): (path.stat().st_dev, path.stat().st_ino, sha(path))
            for path in sorted(delivery["app_lock"].parent.iterdir()) if path.is_file()}


def negative_invocation(supervisor, staged, argv, delivery, prepared, checks,
                        case, reason, error_type, *, mutate=None, timeout=45):
    clear_selection()
    reset_failed_if_needed()
    started = time.monotonic()
    try:
        process, namespaces, values = start_waiting(supervisor, argv)
        _, approved = selection(supervisor, staged, argv, delivery, prepared,
                                process, namespaces, values, mutate=mutate)
        result = finished(timeout=timeout)
        log = invocation_log(process["invocation_id"])
        checks.assert_refusal(log, result, reason, error_type)
    finally:
        # Fault contexts may restore a pathname/mount only after the selected
        # child has terminated, including fixture assertion/timeout failures.
        stop_if_running(SERVICE)
    row = dict(case=case, pid=process["pid"], starttime=process["starttime"],
               invocation_id=process["invocation_id"], selection_sha256=approved,
               elapsed_seconds=round(time.monotonic() - started, 3),
               exception_type=error_type, refusal=reason,
               original_delivery_count=delivery["delivery_count"])
    clear_selection()
    reset_failed_if_needed()
    return row, log


def early_rejections(supervisor, staged, argv, delivery, prepared, checks, faults):
    """Use the same untouched original binding for all early refusals."""
    original = checks.state_snapshot(STATE)
    rows = []

    def retained(row):
        counts(prepared, delivery, 0)
        need(checks.state_snapshot(STATE) == original,
             "early refusal changed original STATE names, identities or bytes")
        need(not (delivery["owner_path"] / "archive-terminal-recovery.json").exists(),
             "early refusal produced terminal intent")
        row.update(protected_state_unchanged=True, signer_high_water=0, owner_accepted=0)
        rows.append(row)
        print("ZOG_ARCHIVE_ADMISSION_REFUSAL " + json.dumps(row, sort_keys=True), flush=True)

    for name, reason, error_type in checks.CASES:
        row, _ = negative_invocation(supervisor, staged, argv, delivery, prepared, checks,
            name, reason, error_type,
            mutate=lambda selected, name=name: checks.mutate_selection(selected, name))
        retained(row)

    for name, candidate in staged["runtime_faults"].items():
        with faults.bind_runtime_fault(candidate, assert_stopped=assert_recovery_stopped) as actual:
            row, _ = negative_invocation(supervisor, staged, argv, delivery, prepared, checks,
                name, "runtime bytes differ", "Hold")
        row["runtime_substitution"] = actual
        retained(row)
        supervisor.verify_runtime(staged["runtime"], staged["runtime_roots"])

    with faults.substitute_custody_inode("app_lock", delivery["app_lock"],
            STATE / ".fixture-held-original", assert_stopped=assert_recovery_stopped) as actual:
        row, _ = negative_invocation(supervisor, staged, argv, delivery, prepared, checks,
            "original_application_lock_inode", "original custody identity differs: " +
            str(delivery["app_lock"]), "ReceiverHold", timeout=120)
    row["custody_substitution"] = actual
    retained(row)
    print("ZOG_ARCHIVE_ADMISSION_MATRIX_PASS " + json.dumps(dict(
        cases=rows, original_delivery_count=delivery["delivery_count"],
        signer_high_water=0, owner_accepted=0, native_accepted=False), sort_keys=True), flush=True)


def final_key_rejection(supervisor, staged, argv, delivery, prepared, checks, faults):
    """A terminal negative retains its legitimate pending third challenge.

    The existing signer ordering checks the key after the receiving owner has
    persisted a challenge. Do not retire it or manufacture an unchanged journal.
    This binding performs no further recovery after this fault.
    """
    counts(prepared, delivery, 2)
    before = checks.state_snapshot(STATE)
    observation_path = delivery["owner_path"] / "archive-ack-observations.json"
    previous = json.loads(observation_path.read_bytes())
    key = STATE / "signer/signer-key.raw"
    with faults.substitute_custody_inode("signer_key", key, STATE / ".fixture-held-original",
            assert_stopped=assert_recovery_stopped) as actual:
        need([actual["original"]["dev"], actual["original"]["ino"]] == prepared["signer_pin"]["key"]
             and [actual["replacement"]["dev"], actual["replacement"]["ino"]] != prepared["signer_pin"]["key"],
             "controlled key fault does not differ from original pin")
        row, log = negative_invocation(supervisor, staged, argv, delivery, prepared, checks,
            "original_signer_key_inode", "independent archive signer recovery unresolved",
            "SignerHold", timeout=240)
        diagnostic = checks.assert_signer_key_location(log, ROOT / "archive_provider_signer_journal.py")
    signed = prepared["signer"].inspect()
    observed = prepared["observation"].inspect()
    current = json.loads(observation_path.read_bytes())
    need(signed["high_water"] == observed["last_accepted"] == observed["accepted_count"] == 2
         and [event["sequence"] for event in signed["events"]] == [1, 2]
         and all(event["signed"] for event in signed["events"])
         and observed["retired_count"] == 0 and observed["pending_nonce"] is not None,
         "key refusal did not retain exactly two accepted observations and a pending challenge")
    need({key: value for key, value in current.items() if key != "events"} ==
         {key: value for key, value in previous.items() if key != "events"}
         and current["last_accepted"] == previous["last_accepted"] == 2
         and current["events"][:-1] == previous["events"]
         and len(current["events"]) == len(previous["events"]) + 1
         and current["events"][-1]["status"] == "pending"
         and current["events"][-1]["challenge"]["minimum_sequence"] == 3
         and current["events"][-1]["challenge"]["nonce"] == observed["pending_nonce"]
         and observed["pending_nonce"] not in [e["challenge"]["nonce"] for e in previous["events"]],
         "key refusal altered old observation evidence or did not retain a fresh third challenge")
    after = checks.state_snapshot(STATE)
    journal_name = str(observation_path.relative_to(STATE))
    need(set(before) == set(after) and all(before[name] == after[name]
         for name in before if name != journal_name),
         "key refusal changed original evidence outside its pending observation journal")
    need(delivery["delivery_count"] == 1, "key refusal redelivered the original credential")
    row.update(custody_substitution=actual, signer_high_water=2, owner_accepted=2,
               pending_nonce=observed["pending_nonce"], minimum_sequence=3,
               original_evidence_unchanged=True, pending_challenge_retained=True)
    print("ZOG_ARCHIVE_SIGNER_KEY_FAILURE_LOCATIONS " + json.dumps(diagnostic, sort_keys=True), flush=True)
    print("ZOG_ARCHIVE_SIGNER_KEY_INODE_HOLD " + json.dumps(row, sort_keys=True), flush=True)


def one_case(supervisor, staged, argv, delivery_module, *, missing_receipt):
    checks = load_module("fixture_rejection_checks", HERE / "archive_recovery_integration_rejections.py")
    faults = load_module("fixture_fault_targets", HERE / "archive_recovery_integration_faults.py")
    nobody = pwd.getpwnam("nobody")
    need(nobody.pw_uid > 0 and nobody.pw_gid > 0, "existing nonroot fixture account unavailable")
    delivery = delivery_module.deliver(STATE, supervisor, app_uid=nobody.pw_uid,
        app_gid=nobody.pw_gid, launch_prefix=staged["launch_prefix"],
        runtime_roots=staged["runtime_roots"],
        helper_path=ROOT / "archive_recovery_integration_delivery.py", missing_receipt=missing_receipt)
    prepared = prepare_journals(supervisor, delivery)
    (STATE / ".fixture-held-original").mkdir(mode=0o700)
    counts(prepared, delivery, 0)
    app_before = app_snapshot(delivery)
    observation_path = delivery["owner_path"] / "archive-ack-observations.json"
    owner_path = delivery["owner_path"] / "archive-provider-ledger.json"
    observation_before, owner_before = observation_path.read_bytes(), owner_path.read_bytes()
    accepted = []
    if not missing_receipt:
        original_state = checks.state_snapshot(STATE)
        process, namespaces, _ = start_waiting(supervisor, argv)
        refuse_key_access(staged, process["pid"])
        values = manager(*supervisor.MANAGER_KEYS)
        selection(supervisor, staged, argv, delivery, prepared, process, namespaces, values,
                  wrong_backing=True)
        negative = finished()
        log = invocation_log(process["invocation_id"])
        need(negative["Result"] == "exit-code" and "STATE backing differs" in log,
             "wrong backing did not produce the specific supervisor HOLD: " + log)
        counts(prepared, delivery, 0)
        need(observation_path.read_bytes() == observation_before and owner_path.read_bytes() == owner_before
             and app_snapshot(delivery) == app_before, "wrong-backing refusal changed original state")
        need(checks.state_snapshot(STATE) == original_state,
             "wrong-backing refusal changed protected STATE")
        clear_selection()
        reset_failed_if_needed()
        print("ZOG_ARCHIVE_WRONG_BACKING_HOLD zero observations, original state retained", flush=True)
        early_rejections(supervisor, staged, argv, delivery, prepared, checks, faults)
    for expected in ([0] if missing_receipt else [1, 2]):
        clear_selection()
        reset_failed_if_needed()
        invocation_started = time.monotonic()
        process, namespaces, values = start_waiting(supervisor, argv)
        selected, digest = selection(supervisor, staged, argv, delivery, prepared,
                                     process, namespaces, values)
        result = finished()
        elapsed_seconds = round(time.monotonic() - invocation_started, 3)
        log = invocation_log(process["invocation_id"])
        if missing_receipt:
            need(result["Result"] == "exit-code" and
                 "original receipt not published; terminal recovery on hold" in log,
                 "missing original receipt did not produce the specific supervisor HOLD: " + log)
            counts(prepared, delivery, 0)
            need(app_snapshot(delivery) == app_before and observation_path.read_bytes() == observation_before
                 and owner_path.read_bytes() == owner_before,
                 "missing-receipt refusal changed original application or owner state")
            need(not (delivery["owner_path"] / "archive-terminal-recovery.json").exists(),
                 "missing receipt produced a terminal intent")
            print("ZOG_ARCHIVE_TWO_PROCESS_MISSING_RECEIPT_HOLD zero observations, original pending retained", flush=True)
            break
        need(result["Result"] == "success", "actual selected recovery failed: " + log)
        reports = [json.loads(line.split(" ", 1)[1]) for line in log.splitlines()
                   if line.startswith("ZOG_ARCHIVE_RECOVERY_RESULT ")]
        need(len(reports) == 1, "missing or duplicate selected recovery report")
        report = reports[0]
        need(report["pid"] == process["pid"] and report["invocation_id"] == process["invocation_id"]
             and report["selection_sha256"] == digest
             and report["result"]["sequence"] == expected
             and report["result"]["receipt_id"] == delivery["receipt_pin"]["receipt_id"]
             and report["result"]["receipt_sha256"] == delivery["receipt_sha256"]
             and report["result"]["redelivery_authorized"] is False
             and report["result"]["native_accepted"] is False,
             "actual supervisor result differs")
        nonces = counts(prepared, delivery, expected)
        need(app_snapshot(delivery) == app_before, "original application publication changed")
        accepted.append(dict(pid=process["pid"], starttime=process["starttime"],
                             invocation_id=process["invocation_id"], selection_sha256=digest,
                             elapsed_seconds=elapsed_seconds,
                             sequence=expected, nonce=nonces[-1], boot_id=process["boot_id"],
                             executable_sha256=process["executable_sha256"],
                             cmdline_sha256=process["cmdline_sha256"], cgroup=process["cgroup"],
                             namespaces=namespaces, capabilities=process["capabilities"],
                             manager=selected["manager"], state_backing=selected["backing"]))
        if expected == 1:
            installed = owner_path.read_bytes()
            # Leave the exact first grant in place: another actual service
            # invocation must refuse it without any signer/owner advancement.
            before_log = output("journalctl", "-u", SERVICE, "--no-pager", "-o", "cat")
            subprocess.run(["systemctl", "start", SERVICE], check=False)
            stale = finished()
            stale_log = output("journalctl", "-u", SERVICE, "--no-pager", "-o", "cat")
            need(stale["Result"] == "exit-code" and
                 stale_log.count("wrong selected process") > before_log.count("wrong selected process"),
                 "stale process grant did not produce the specific supervisor HOLD")
            counts(prepared, delivery, 1)
            need(owner_path.read_bytes() == installed and app_snapshot(delivery) == app_before,
                 "stale selection changed original state")
        else:
            need(owner_path.read_bytes() == installed, "retry rewrote installed owner ledger")
    clear_selection()
    reset_failed_if_needed()
    if accepted:
        need(len(accepted) == 2 and accepted[0]["pid"] != accepted[1]["pid"]
             and accepted[0]["invocation_id"] != accepted[1]["invocation_id"]
             and accepted[0]["selection_sha256"] != accepted[1]["selection_sha256"]
             and accepted[0]["nonce"] != accepted[1]["nonce"],
             "recoveries did not use distinct selected processes and challenges")
        print("ZOG_ARCHIVE_TWO_PROCESS_PASS " + json.dumps(dict(
            observations=accepted, signer_high_water=[0, 1, 2], owner_accepted=[0, 1, 2],
            runtime_inventory_sha256=supervisor.digest(staged["runtime"]),
            runtime_file_count=len(staged["runtime"]), unit_sha256=selected["grant"]["unit_sha256"],
            systemctl_sha256=selected["systemctl_sha256"],
            original_pin_sha256={name: supervisor.digest(prepared[name])
                                 for name in ("owner_pin", "state_pin", "signer_pin")},
            original_identities=dict(
                state=prepared["state_pin"]["identities"][str(STATE)],
                state_backend=prepared["state_pin"]["backend"],
                owner_directory=prepared["owner_pin"]["root"],
                owner_lock=prepared["owner_pin"]["lock"], owner_marker=prepared["owner_pin"]["marker"],
                application_lock=prepared["state_pin"]["identities"][str(delivery["app_lock"])],
                signer_directory=prepared["signer_pin"]["root"],
                signer_lock=prepared["signer_pin"]["lock"]),
            original_request_id=delivery["request"]["request_id"],
            original_delivery_id=delivery["signed_delivery"]["delivery"]["delivery_id"],
            original_delivery_count=delivery["delivery_count"], transport_counts=delivery["transport_counts"],
            receipt_id=delivery["receipt_pin"]["receipt_id"], receipt_sha256=delivery["receipt_sha256"],
            stale_grant_refused=True, native_accepted=False), sort_keys=True), flush=True)
        final_key_rejection(supervisor, staged, argv, delivery, prepared, checks, faults)


def run_owner_worker(supervisor, staged, argv, *, missing_receipt, interruption=None):
    """Reap the only owner process that imports the mounted native runtime.

    The outer fixture process retains mount/unit cleanup. Both positive
    recovery invocations stay inside this one trusted owner worker and share
    their original files. The production restricted roles do not fork.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    pid = os.fork()
    if pid == 0:
        code = 1
        try:
            sys.path[:0] = staged["runtime_roots"]
            delivery_module = load_module("fixture_original_delivery",
                                          ROOT / "archive_recovery_integration_delivery.py")
            if interruption is None:
                one_case(supervisor, staged, argv, delivery_module, missing_receipt=missing_receipt)
            else:
                fixture = load_module("fixture_interrupted_owner", HERE / "archive_recovery_interruption_owner.py")
                fixture.one_interruption(sys.modules[__name__] if __name__ != "__main__" else sys.modules["__main__"],
                    supervisor, staged, argv, delivery_module, interruption)
            code = 0
        except BaseException:
            import traceback
            traceback.print_exc()
        finally:
            sys.stdout.flush()
            sys.stderr.flush()
        # Do not unwind the inherited outer cleanup while native libraries
        # remain mapped here. Exit unmaps them before the outer wait returns.
        os._exit(code)
    try:
        _, status = os.waitpid(pid, 0)
    except BaseException:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)
        raise
    return os.waitstatus_to_exitcode(status)


def main():
    need(os.geteuid() == 0 and Path("/proc/1/comm").read_text().strip() == "systemd",
         "actual disposable root/systemd fixture required")
    need(os.environ.get("GITHUB_ACTIONS") == "true" and
         os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "hosted disposable CI only")
    need(len(sys.argv) == 5, "expected root-control, archive-mirror, host-identify and dependency directories")
    root_control, archive, identify, dependency = [Path(path).resolve() for path in sys.argv[1:]]
    interruption = os.environ.get("ZOG_ARCHIVE_INTERRUPT_CASE")
    if interruption is not None:
        cases = load_module("fixture_interruption_cases", HERE / "archive_recovery_interruption_probe.py")
        need(interruption in cases.CASES, "unknown selected fixture interruption")
    need(not any(path.exists() or path.is_symlink() for path in (ROOT, FAULT_ROOT, STATE, APPROVAL, UNIT, *DENIAL_UNITS)),
         "fixture would replace existing resources")
    need(manager("LoadState")["LoadState"] == "not-found", "fixed service already exists")
    need(manager("LoadState", service=APP_SERVICE)["LoadState"] == "not-found",
         "fixture app service already exists")
    created, mounted = [], []
    unit_created = False
    runtime_faults = {}
    try:
        for path, mode in ((ROOT, 0o755), (FAULT_ROOT, 0o700), (STATE, 0o711), (APPROVAL, 0o700)):
            path.mkdir(mode=mode, parents=True)
            created.append(path)
        run("mount", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs", str(ROOT))
        mounted.append(ROOT)
        builder = load_module("archive_fixture_runtime", HERE / "archive_recovery_integration_runtime.py")
        staged = builder.stage_runtime(ROOT,
            {"host-install": HERE.parents[1], "root-control": root_control,
             "archive-mirror": archive, "host-identify": identify}, dependency_root=dependency,
            extra_files={"bootstrap.py": HERE / "archive_recovery_integration_bootstrap.py",
                         "integration_settings.py": HERE / "archive_recovery_integration_settings.py",
                         "interruption_probe.py": HERE / "archive_recovery_interruption_probe.py",
                         "key_probe.py": HERE / "archive_recovery_integration_key_probe.py",
                         "archive_recovery_integration_delivery.py": HERE / "archive_recovery_integration_delivery.py"})
        run("mount", "-t", "tmpfs", "-o", "mode=0700,nosuid,nodev", "tmpfs", str(FAULT_ROOT))
        mounted.append(FAULT_ROOT)
        faults = load_module("fixture_runtime_fault_targets", HERE / "archive_recovery_integration_faults.py")
        runtime_faults = faults.stage_runtime_faults(staged, FAULT_ROOT)
        staged["runtime_faults"] = runtime_faults
        run("mount", "-o", "remount,ro,nosuid,nodev", str(FAULT_ROOT))
        run("mount", "-o", "remount,ro,nosuid,nodev", str(ROOT))
        supervisor = load_module("owner_archive_supervisor", staged["supervisor"])
        supervisor.verify_runtime(staged["runtime"], staged["runtime_roots"])
        supervisor.verify_companions(staged["runtime"])
        refuse_altered_role(supervisor, staged)
        # Keep staged site imports out of this outer process. It must be able
        # to unmount the runtime after each runtime-using owner worker exits.
        argv = staged["launch_prefix"] + [str(ROOT / "bootstrap.py")]
        service = (HERE / "archive_recovery_integration.service").read_text().replace(
            "@EXEC_START@", " ".join(quote(part) for part in argv))
        write_once(UNIT, service.encode(), 0o644)
        unit_created = True
        run("systemd-analyze", "verify", str(UNIT))
        run("systemctl", "daemon-reload")
        for missing in ((False, True) if interruption is None else (False,)):
            # Each case has a fresh synthetic binding on its own original
            # mounted fixture STATE. The two positive recoveries share every
            # original inode; no journal is reset or repinned between them.
            run("mount", "-t", "tmpfs", "-o", "mode=0711,nosuid,nodev", "tmpfs", str(STATE))
            mounted.append(STATE)
            worker_status = run_owner_worker(supervisor, staged, argv, missing_receipt=missing, interruption=interruption)
            stop_if_running(SERVICE)
            stop_if_running(APP_SERVICE)
            need(worker_status == 0, "trusted fixture owner worker failed")
            run("umount", str(STATE))
            mounted.remove(STATE)
    finally:
        if unit_created:
            stop_if_running(SERVICE)
            stop_if_running(APP_SERVICE)
            for unit in DENIAL_UNITS:
                if unit.exists():
                    stop_if_running(unit.name)
                    unit.unlink()
            UNIT.unlink(missing_ok=True)
            run("systemctl", "daemon-reload")
        # An interrupted owner worker may leave a test bind mounted. The worker
        # is reaped and its services stopped before ordinary bind unmounts.
        actual_mounts = {line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()}
        for candidate in runtime_faults.values():
            if str(candidate["target"]) in actual_mounts:
                run("umount", str(candidate["target"]))
        for path in reversed(mounted):
            run("umount", str(path))
        for path in reversed(created):
            if path.is_dir():
                shutil.rmtree(path)


if __name__ == "__main__":
    main()
