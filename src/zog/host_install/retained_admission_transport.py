"""Protected retained receipt observation and descriptor transport.

The migration owner must publish the completed records under the existing
STATE operations lock. This observer never creates records, completes a
migration, changes ownership, or starts a service.
"""
from contextlib import contextmanager, ExitStack
import array
import fcntl
import os
import socket
import stat

from . import retained_managed_identity as retained
from .state_contract import canonical, decode, digest, header, identifier, require, sha
from .state_initialize import held, operations
from .state_inspect import directory, metadata
from .state_provision import prepared_layout

RECORDS = ("plan.json", "journal.json", "source-proof.json",
           "final-proof.json", retained.FILE)
SELECTION = "managed-retained-selection.json"
STATION = "managed-station-binding.json"
REQUEST = "zog-host-retained-admission-request"


def selected(context):
    return context.bundle["installation"]["operation"] == "migration"


def _open_record(stack, parent, name, mode):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                 os.O_CLOEXEC, dir_fd=parent)
    stack.callback(os.close, fd)
    metadata(fd, 0, 0, mode, False)
    require(os.fstat(fd).st_dev == os.fstat(parent).st_dev,
            "retained-admission-record", "record mount changed")
    return fd


@contextmanager
def verified_fds(context):
    """Fixed protected selection, under existing shared operations lock.

    Selection is independently provisioned by the installer owner, never
    supplied by the peer. Missing/incomplete records refuse admission.
    """
    from .state_admission import bindings, read_lock
    require(os.geteuid() == 0 and selected(context),
            "retained-admission-selection", "root retained observation required")
    context.recheck()
    prepared_layout(context)
    with operations(context) as ops, read_lock(ops), ExitStack() as stack:
        held(ops)
        config = directory("/etc/zog/host-install")
        stack.callback(os.close, config)
        metadata(config, 0, 0, 0o755)
        selection_fd = _open_record(stack, config, SELECTION, 0o444)
        selection = retained._root_record(selection_fd, 0o444)
        header(selection, "zog-managed-retained-selection",
               "migration_id plan_sha256")
        identifier(selection["migration_id"])
        sha(selection["plan_sha256"])
        station_fd = _open_record(stack, config, STATION, 0o444)
        records = os.open("retained-managed", os.O_RDONLY | os.O_DIRECTORY |
                          os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=ops)
        stack.callback(os.close, records)
        metadata(records, 0, 0, 0o700)
        require(os.fstat(records).st_dev == os.fstat(ops).st_dev
                and set(os.listdir(records)) == set(RECORDS),
                "retained-admission-record", "incomplete or foreign migration records")
        plan, journal, source, final, receipt = [
            _open_record(stack, records, name, 0o600) for name in RECORDS]
        require(retained._root_record(plan)["migration_id"] == selection["migration_id"],
                "retained-admission-record", "migration selection differs")
        home = os.open("host-discover", os.O_RDONLY | os.O_DIRECTORY |
                       os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=context.fd)
        stack.callback(os.close, home)
        metadata(home, 970, 970, 0o700)
        identity = os.open("identity", os.O_RDONLY | os.O_DIRECTORY |
                           os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=home)
        stack.callback(os.close, identity)
        proof = retained.validate_admission_fds(
            context, identity, receipt, plan, journal, station_fd, source,
            final, approved_plan_sha256=selection["plan_sha256"])
        record = retained._root_record(receipt)
        b = record["binding"]
        projection = {"kind": retained.RECEIPT, "receipt_sha256": proof["receipt_sha256"],
                      **{k: b[k] for k in ("host_id", "fingerprint", "installation_id",
                                          "state_volume_id", "authorization_id", "station_key_id")}}
        obs = dict(status="consumption-observed", recovery_hold=False,
                   receipt=projection, bindings=bindings(context),
                   identity_action="verify-existing", control_authorized=False,
                   transport_enabled=False)
        def recheck():
            held(ops)
            context.recheck()
            require(set(os.listdir(records)) == set(RECORDS),
                    "retained-admission-record", "migration inventory changed")
            for parent, name, fd in [(config, SELECTION, selection_fd),
                                      (config, STATION, station_fd),
                                      (ops, "retained-managed", records),
                                      *[(records, n, f) for n, f in zip(
                                          RECORDS, (plan, journal, source, final, receipt))]]:
                named = os.stat(name, dir_fd=parent, follow_symlinks=False)
                current = os.fstat(fd)
                require((named.st_dev, named.st_ino) == (current.st_dev, current.st_ino),
                        "retained-admission-record", "record replaced")
            require(retained._root_record(selection_fd, 0o444) == selection
                    and retained._root_record(receipt) == record
                    and retained.validate_admission_fds(
                        context, identity, receipt, plan, journal, station_fd, source,
                        final, approved_plan_sha256=selection["plan_sha256"]) == proof
                    and bindings(context) == obs["bindings"],
                    "retained-admission-record", "observation changed")
        recheck()
        yield obs, identity, receipt
        recheck()


def send(connection, response, descriptors):
    raw = canonical(response)
    rights = array.array("i", descriptors)
    count = connection.sendmsg([raw], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])
    require(count > 0, "retained-admission-wire", "short descriptor response")
    connection.sendall(raw[count:])


@contextmanager
def receive(connection, limit):
    """Collect and close all received descriptors even on malformed responses."""
    descriptors = []
    data = bytearray()
    try:
        while True:
            chunk, ancillary, flags, _ = connection.recvmsg(
                min(4096, limit + 1 - len(data)),
                socket.CMSG_SPACE(16 * array.array("i").itemsize),
                socket.MSG_CMSG_CLOEXEC)
            valid = True
            for level, kind, raw in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    a = array.array("i")
                    a.frombytes(raw[:len(raw) - len(raw) % a.itemsize])
                    descriptors.extend(a)
                    valid &= len(raw) % a.itemsize == 0
                else:
                    valid = False
            require(valid and not flags & (socket.MSG_CTRUNC | socket.MSG_TRUNC)
                    and len(descriptors) <= 2,
                    "retained-admission-wire", "invalid descriptor envelope")
            data.extend(chunk)
            require(len(data) <= limit, "retained-admission-wire", "oversized response")
            if not chunk:
                break
        response = decode(bytes(data))
        require(type(response) is dict and type(response.get("ok")) is bool
                and len(descriptors) == (2 if response["ok"] else 0),
                "retained-admission-wire", "wrong descriptor count")
        yield response, descriptors
    finally:
        for fd in descriptors:
            os.close(fd)


def validate_descriptors(context, observation, descriptors):
    identity, receipt = descriptors
    require(identity >= 3 and receipt >= 3 and identity != receipt,
            "retained-admission-wire", "distinct descriptor pair required")
    for fd in descriptors:
        require(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY,
                "retained-admission-wire", "read-only descriptors required")
    metadata(identity, 970, 970, 0o700)
    record = retained._root_record(receipt)
    b = record["binding"]
    require(record["kind"] == retained.RECEIPT
            and record["status"] == "consumed-retained"
            and observation["receipt"] == {
                "kind": retained.RECEIPT, "receipt_sha256": digest(record),
                **{k: b[k] for k in ("host_id", "fingerprint", "installation_id",
                                    "state_volume_id", "authorization_id", "station_key_id")}}
            and b["bundle_sha256"] == digest(context.bundle)
            and retained.inode(os.fstat(identity)) == record["final"]["identity_inode"]
            and os.fstat(identity).st_dev == os.fstat(context.fd).st_dev,
            "retained-admission-wire", "descriptor binding differs")
    retained._selected_identity(context, identity)
    return record
