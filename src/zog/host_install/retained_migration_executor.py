"""Explicit retained identity migration transaction on verified persistent STATE.

Internal root installer API, not a boot hook or unprivileged RPC. The native
owner must independently select the approved plan, canonical source/custody
descriptors, prepared STATE and committed installation configuration, and
persistently fence both legacy and managed service starts. No private key
bytes leave the original/final service-account worker.
"""
from contextlib import ExitStack
import ctypes
import fcntl
import os
import signal
import stat

from . import retained_managed_identity as r
from .state_account_migration_native import _noreplace
from .state_contract import canonical, decode, digest, require
from .state_initialize import held, operations
from .state_inspect import metadata
from .state_io import ensure_directory, lock, publish, raw, rename_new
from .state_provision import prepared_layout

TRANSFER = "retained-transfer"
PENDING = "retained-managed-pending"
COMMITTED = "retained-managed"
FINAL = (r.UID, r.GID)


def check(ok, detail):
    require(ok, "retained-migration", detail)


def _open_dir(parent, name):
    try:
        return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                       os.O_CLOEXEC, dir_fd=parent)
    except FileNotFoundError:
        return None


def _track(stack, fd):
    if fd is not None:
        stack.callback(os.close, fd)
    return fd


def _record(stack, parent, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                 os.O_CLOEXEC, dir_fd=parent)
    return _track(stack, fd)


def _get(parent, name):
    data = raw(parent, name, links=(1, 2))
    if data is None:
        return None
    value = decode(data)
    check(canonical(value) == data, "noncanonical transaction record")
    _put(parent, name, value)  # reconcile only exact interrupted link publication
    return value


def _put(parent, name, value):
    """Resume a positively identified prefix of our own fixed pending record.

    The parent is root-private and the caller holds the installer lock.
    Conflicting bytes, unknown links or foreign names still HOLD.
    """
    publish(parent, name, canonical(value), resume_prefix=True)


def _move(src, old, dest, new):
    _noreplace(src, old, dest, new)
    os.fsync(src)
    os.fsync(dest)


def _worker(uid, gid, allowed, action):
    """Single-threaded root installer only; child drops all privilege first."""
    check(uid > 0 and gid > 0, "non-root identity account required")
    parent_pid = os.getpid()
    rd, wr = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(rd)
            keep = set(allowed) | {wr, 0, 1, 2}
            for name in os.listdir("/proc/self/fd"):
                fd = int(name)
                if fd not in keep:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (uid, uid, gid, gid):
                os._exit(2)
            # setuid clears PDEATHSIG: establish it after dropping privilege.
            if ctypes.CDLL(None, use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent_pid:
                os._exit(2)
            signal.signal(signal.SIGALRM, signal.SIG_DFL)
            signal.alarm(30)
            data = canonical(action())
            if len(data) > 65536:
                os._exit(2)
            with os.fdopen(wr, "wb") as out:
                out.write(data)
            os._exit(0)
        except BaseException:
            os._exit(2)  # Never report private key material or worker exception text.
    os.close(wr)
    try:
        with os.fdopen(rd, "rb") as inp:
            data = inp.read(65537)
    finally:
        _, status = os.waitpid(pid, 0)
    check(status == 0 and 0 < len(data) <= 65536,
          "identity-owner worker failed; retain transaction")
    return decode(data)


def _proof(fd, plan_fd, plan, approved, phase, journal_sha=None):
    owner = (plan["source"]["uid"], plan["source"]["gid"]) if phase == "source" else FINAL
    return _worker(*owner, (fd, plan_fd), lambda: r.proof(
        fd, plan_fd, approved, phase=phase, journal_sha256=journal_sha))


def _copy(source, stage, plan):
    """Copy the closed source inventory as its original non-root owner.

    The root-private staging parent prevents any other service from opening
    the stage. A crash may leave an exact prefix; only that prefix is resumed.
    """
    b, w = plan["binding"], plan["source"]
    uid, gid = w["uid"], w["gid"]

    def action():
        r._load_service_key(source, b["host_id"], b["fingerprint"])
        lockfd = os.open("key.lock", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=source)
        try:
            fcntl.flock(lockfd, fcntl.LOCK_EX)
            check(r.observe_identity(source, uid, gid, b["host_id"], b["fingerprint"]) == w,
                  "original identity changed")
            check(set(os.listdir(stage)) <= set(w["entries"]), "foreign staging entry")
            for name, expected in sorted(w["entries"].items()):
                item, data = r._entry(source, name, uid, gid, w["identity_inode"][0])
                check(item["inode"] == expected["inode"] and item["size"] == expected["size"]
                      and ("sha256" not in expected or item["sha256"] == expected["sha256"]),
                      "source entry changed")
                flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                try:
                    fd = os.open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=stage)
                    os.fchmod(fd, 0o600)
                except FileExistsError:
                    fd = os.open(name, flags, dir_fd=stage)
                try:
                    metadata(fd, uid, gid, 0o600, False)
                    st = os.fstat(fd)
                    check(st.st_dev == os.fstat(stage).st_dev and st.st_size <= len(data)
                          and os.pread(fd, st.st_size, 0) == data[:st.st_size],
                          "staging prefix differs")
                    offset = st.st_size
                    while offset < len(data):
                        n = os.pwrite(fd, data[offset:], offset)
                        check(n > 0, "short identity copy")
                        offset += n
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.fsync(stage)
            check(r.observe_identity(source, uid, gid, b["host_id"], b["fingerprint"]) == w,
                  "source changed while copying")
            r._load_service_key(stage, b["host_id"], b["fingerprint"])
            result = r.observe_identity(stage, uid, gid, b["host_id"], b["fingerprint"])
            r._continuity(w, result, "cross-device-copy")
            return result
        finally:
            os.close(lockfd)

    return _worker(uid, gid, (source, stage), action)


def _owner(fd, witness, before, after):
    """Resume exact inode-by-inode ownership transition, no root key read."""
    info = os.fstat(fd)
    check(r.inode(info) == witness["identity_inode"]
          and stat.S_IMODE(info.st_mode) == 0o700
          and (info.st_uid, info.st_gid) in (before, after)
          and set(os.listdir(fd)) == set(witness["entries"]),
          "identity ownership transition inventory differs")
    for name, expected in sorted(witness["entries"].items()):
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        pair = (st.st_uid, st.st_gid)
        check(pair in (before, after), "foreign identity owner")
        item, _ = r._entry(fd, name, *pair, info.st_dev,
                           metadata_only=name == "identity.pem")
        check(item == expected, "identity entry differs from retained witness")
        if pair != after:
            os.chown(name, *after, dir_fd=fd, follow_symlinks=False)
        # Also fsync already-transitioned entries: a previous process may
        # have died between chown and fsync. Never read private bytes here.
        handle = os.open(name, os.O_WRONLY | os.O_NOFOLLOW |
                         os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        try:
            metadata(handle, *after, 0o600, False)
            check(r.inode(os.fstat(handle)) == expected["inode"], "entry substituted")
            os.fsync(handle)
        finally:
            os.close(handle)
    os.fchown(fd, *after)
    os.fsync(fd)


def _observed(fd, plan, owner):
    return r.observe_identity(fd, *owner, plan["binding"]["host_id"],
                              plan["binding"]["fingerprint"])


def execute(context, source_parent, custody_parent, plan_fd, station_fd, *,
            approved_plan_sha256, verify_fenced, verify_installation,
            rollback=False, checkpoint=lambda _: None):
    """Transfer/commit or explicitly roll back BEFORE the receipt commit.

    Call from the selected native installer in an exclusive maintenance
    window. verify_fenced must independently verify persistent systemd
    fencing of both old/new services and absence of processes/jobs;
    verify_installation must verify the exact committed canonical config,
    account mapping and selected STATE backing. Both raise on mismatch.
    No callback is selected by an unprivileged client. The API has no CLI.
    """
    check(os.geteuid() == 0 and os.getegid() == 0, "root installer required")
    context.recheck()
    prepared_layout(context)
    plan = r._root_record(plan_fd)
    pin = r._root_record(station_fd, 0o444)
    pub = r._plan(plan, r._binding(context.bundle, pin), approved_plan_sha256)
    w = plan["source"]
    old = (w["uid"], w["gid"])
    check(min(old) > 0 and w["identity_inode"][0] == os.fstat(source_parent).st_dev
          == os.fstat(custody_parent).st_dev, "wrong original filesystem")
    metadata(custody_parent, 0, 0, 0o700)
    check(r.inode(os.fstat(source_parent)) != r.inode(os.fstat(custody_parent)),
          "original and custody parents must differ")
    same = os.fstat(context.fd).st_dev == w["identity_inode"][0]
    check(same == (plan["move"] == "rename"), "selected move/filesystem mismatch")

    def gate():
        verify_fenced()
        verify_installation()
        context.recheck()
        prepared_layout(context)

    with operations(context) as ops, lock(ops), ExitStack() as stack:
        held(ops)
        gate()
        home = _track(stack, os.open("host-discover", os.O_RDONLY | os.O_DIRECTORY |
                                    os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=context.fd))
        metadata(home, *FINAL, 0o700)
        check(os.fstat(home).st_dev == os.fstat(context.fd).st_dev, "nested identity mount")
        if COMMITTED in os.listdir(ops):
            check(TRANSFER in os.listdir(ops), "committed transfer intent missing")
        tx = _track(stack, ensure_directory(ops, TRANSFER, 0, 0, 0o700))
        intent = {"schema":1, "kind":"zog-retained-transfer-intent",
                  "plan_sha256":approved_plan_sha256,
                  "state_inode":r.inode(os.fstat(context.fd)),
                  "source_parent":r.inode(os.fstat(source_parent)),
                  "custody_parent":r.inode(os.fstat(custody_parent))}
        allowed = {"intent.json", "source-proof.json", "copy-witness.json",
                   "rollback.json", "rolled-back.json", "identity", ".pending-dir.identity"}
        check(set(os.listdir(tx)) <= allowed | {".pending." + n for n in allowed
                                                if n.endswith(".json")},
              "foreign transfer record")
        if COMMITTED in os.listdir(ops):
            check(_get(tx, "intent.json") == intent, "committed transfer intent differs")
        _put(tx, "intent.json", intent)
        source = _track(stack, _open_dir(source_parent, "identity"))
        stage = _track(stack, _open_dir(tx, "identity"))
        final = _track(stack, _open_dir(home, "identity"))
        committed = _track(stack, _open_dir(ops, COMMITTED))
        if committed is not None:
            check("rollback.json" not in os.listdir(tx) and "rolled-back.json" not in os.listdir(tx)
                  and PENDING not in os.listdir(ops), "conflicting committed transaction")
            check(not rollback and source is None and stage is None and final is not None,
                  "committed migration cannot be rolled back by transfer executor")
            metadata(committed, 0, 0, 0o700)
            check(set(os.listdir(committed)) == {"plan.json","journal.json","source-proof.json",
                                               "final-proof.json",r.FILE}, "foreign committed records")
            records = [_record(stack, committed, n) for n in
                       ("plan.json","journal.json","source-proof.json","final-proof.json",r.FILE)]
            result = r.validate_admission_fds(context, final, records[4], records[0],
                records[1], station_fd, records[2], records[3],
                approved_plan_sha256=approved_plan_sha256)
            gate()
            # Historical receipt validation is not proof of the current key.
            # Sidecars may have legitimately changed since the commit.
            live = _observed(final, plan, FINAL)
            receipt = r._root_record(records[4])
            check(r._stable(live) == r._stable(receipt["final"]),
                  "committed identity witness differs")
            journal_sha = digest(r._root_record(records[1]))
            fresh = _proof(final, plan_fd, plan, approved_plan_sha256,
                           "final", journal_sha)
            r._verify_proof(pub, fresh, "final", approved_plan_sha256, journal_sha, live)
            r._selected_identity(context, final)
            gate()
            os.fsync(committed)
            os.fsync(ops)  # Reconcile an interruption between rename and fsync.
            return {"status":"committed", **result, "service_key_verified":True,
                    "service_started":False}
        check(stage is None or final is None, "two selected destination identities")
        saved = _get(tx, "source-proof.json")
        custody_name = "retained-" + plan["migration_id"]
        custody = _track(stack, ensure_directory(custody_parent, custody_name, 0, 0, 0o700))
        retained = _track(stack, _open_dir(custody, "original"))
        check(set(os.listdir(custody)) <= {"original"}, "foreign original custody")
        check(not same or retained is None, "unexpected original copy in rename")
        check(source is None or retained is None, "two original identities")
        if not rollback:
            check(not set(os.listdir(tx)) & {".pending.rollback.json", ".pending.rolled-back.json"},
                  "rollback publication incomplete; resume rollback")
        stopped = _get(tx, "rollback.json")
        if stopped is not None:
            check(rollback and stopped == intent, "transaction rolled back or rolling back")

        if saved is None:
            check(source is not None and stage is None and final is None and retained is None,
                  "original source proof missing before move")
            check(_observed(source, plan, old) == w, "original witness changed")
            saved = _proof(source, plan_fd, plan, approved_plan_sha256, "source")
            r._verify_proof(pub, saved, "source", approved_plan_sha256, None, w)
            _put(tx, "source-proof.json", saved)
        r._verify_proof(pub, saved, "source", approved_plan_sha256, None, w)
        checkpoint("source-proof-durable")

        if rollback:
            _put(tx, "rollback.json", intent)
            checkpoint("rollback-intent")
            if same:
                candidate = stage if stage is not None else final
                if candidate is not None:
                    check(source is None, "original path occupied on rollback")
                    _owner(candidate, w, FINAL, old)
                    restored_proof = _proof(candidate, plan_fd, plan, approved_plan_sha256, "source")
                    r._verify_proof(pub, restored_proof, "source", approved_plan_sha256, None, w)
                    check(restored_proof == saved, "original rollback proof differs")
                    _move(tx if stage is not None else home, "identity", source_parent, "identity")
                    checkpoint("original-restored")
                else:
                    check(source is not None, "original identity missing")
            else:
                if final is not None:
                    witness = _get(tx, "copy-witness.json")
                    check(stage is None and witness is not None
                          and _observed(final, plan, FINAL) == {**witness, "uid":FINAL[0], "gid":FINAL[1]},
                          "foreign published copy on rollback")
                    # Preserve copied data under root-only custody, never unlink.
                    _move(home, "identity", tx, "identity")
                    checkpoint("copy-quarantined")
                if retained is not None:
                    check(source is None and _observed(retained, plan, old) == w,
                          "retained original differs")
                    restored_proof = _proof(retained, plan_fd, plan, approved_plan_sha256, "source")
                    r._verify_proof(pub, restored_proof, "source", approved_plan_sha256, None, w)
                    check(restored_proof == saved, "retained rollback proof differs")
                    _move(custody, "original", source_parent, "identity")
                    checkpoint("original-restored")
                else:
                    check(source is not None, "original identity missing")
            restored = _track(stack, _open_dir(source_parent, "identity"))
            check(restored is not None and _observed(restored, plan, old) == w,
                  "rollback did not restore original witness")
            r._verify_proof(pub, _proof(restored, plan_fd, plan, approved_plan_sha256, "source"),
                            "source", approved_plan_sha256, None, w)
            gate()
            for parent in (source_parent, custody, tx, home):
                os.fsync(parent)
            _put(tx, "rolled-back.json", intent)
            return {"status":"rolled-back", "fingerprint":plan["binding"]["fingerprint"],
                    "service_started":False, "managed_admission_authorized":False}

        gate()
        if same:
            if source is not None:
                check(stage is None and final is None and _observed(source, plan, old) == w,
                      "original/destination conflict")
                _move(source_parent, "identity", tx, "identity")
                stage = source
                checkpoint("original-renamed")
            check(stage is not None or final is not None, "renamed identity missing")
            witness = w
        else:
            if source is not None:
                check(stage is None and final is None and _observed(source, plan, old) == w,
                      "original/destination conflict")
                _move(source_parent, "identity", custody, "original")
                retained = source
                checkpoint("original-quarantined")
            check(retained is not None and _observed(retained, plan, old) == w,
                  "original custody differs")
            witness = _get(tx, "copy-witness.json")
            if witness is None:
                check(final is None, "destination published without copy witness")
                if stage is None:
                    stage = _track(stack, ensure_directory(tx, "identity", *old, 0o700))
                witness = _copy(retained, stage, plan)
                _put(tx, "copy-witness.json", witness)
                checkpoint("copy-witness-durable")
            r._continuity(w, witness, plan["move"])
            check(stage is not None or final is not None, "verified copy missing")
        if stage is not None:
            _owner(stage, witness, old, FINAL)
            checkpoint("ownership-durable")
            gate()
            _move(tx, "identity", home, "identity")
            final = stage
            checkpoint("identity-published")
        check(final is not None, "selected identity absent")
        live = _observed(final, plan, FINAL)
        r._continuity(w, live, plan["move"])
        check(live == {**witness, "uid":FINAL[0], "gid":FINAL[1]},
              "published identity differs from selected staged witness")
        r._selected_identity(context, final)
        # Re-fsync both sides of earlier moves on a resumed transaction.
        for parent in (source_parent, custody, tx, home):
            os.fsync(parent)
        gate()
        # The final install/state readback precedes the complete journal.
        journal = {"schema":1, "kind":r.JOURNAL, "migration_id":plan["migration_id"],
                   "plan_sha256":approved_plan_sha256, "status":"complete",
                   "completed":r.STAGES, "active":None}
        pending = _track(stack, ensure_directory(ops, PENDING, 0, 0, 0o700))
        _put(pending, "plan.json", plan)
        _put(pending, "source-proof.json", saved)
        _put(pending, "journal.json", journal)
        # Every precommit attempt must actually load the final service key.
        # The stored signature authenticates history, not current key bytes.
        gate()
        final_proof = _proof(final, plan_fd, plan, approved_plan_sha256,
                             "final", digest(journal))
        r._verify_proof(pub, final_proof, "final", approved_plan_sha256, digest(journal), live)
        prior = _get(pending, "final-proof.json")
        check(prior is None or prior == final_proof, "durable final proof differs")
        _put(pending, "final-proof.json", final_proof)
        checkpoint("final-proof-durable")
        plan2, j2, sp2, fp2 = [_record(stack, pending, n) for n in
                               ("plan.json","journal.json","source-proof.json","final-proof.json")]
        receipt = r.receipt_from_fds(context, final, plan2, j2, station_fd, sp2, fp2,
                                     approved_plan_sha256=approved_plan_sha256)
        _put(pending, r.FILE, receipt)
        checkpoint("receipt-staged")
        check(set(os.listdir(pending)) == {"plan.json","journal.json","source-proof.json",
                                          "final-proof.json",r.FILE}, "foreign completion record")
        rec = _record(stack, pending, r.FILE)
        result = r.validate_admission_fds(context, final, rec, plan2, j2, station_fd, sp2, fp2,
                                           approved_plan_sha256=approved_plan_sha256)
        gate()
        check("identity" not in os.listdir(source_parent), "legacy identity path recreated")
        if not same:
            # The original must still be in its protected, selected custody.
            # Metadata alone cannot prove the private bytes survived.
            named = _track(stack, _open_dir(custody, "original"))
            check(named is not None and r.inode(os.fstat(named)) == r.inode(os.fstat(retained))
                  and _observed(named, plan, old) == w, "original custody changed")
            fresh_source = _proof(named, plan_fd, plan, approved_plan_sha256, "source")
            r._verify_proof(pub, fresh_source, "source", approved_plan_sha256, None, w)
            check(fresh_source == saved, "retained original proof differs")
        gate()
        r._selected_identity(context, final)
        check(_observed(final, plan, FINAL) == live, "final witness changed before commit")
        fresh_final = _proof(final, plan_fd, plan, approved_plan_sha256,
                             "final", digest(journal))
        r._verify_proof(pub, fresh_final, "final", approved_plan_sha256, digest(journal), live)
        check(fresh_final == final_proof, "final proof changed before commit")
        r._selected_identity(context, final)
        # Single atomic admission commit point: the listener cannot observe
        # the pending directory, even though its complete journal is durable.
        rename_new(ops, PENDING, COMMITTED)
        os.fsync(ops)
        checkpoint("receipt-committed")
        return {"status":"committed", **result, "service_key_verified":True,
                "service_started":False}
