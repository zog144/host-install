"""Retained identity receipt candidate; no native entrypoint or migration authority.

The protected installer selects the actual paths and approved plan, fences both
services and verifies STATE. Only the identity owner reads the private key.
"""
import base64
import fcntl
import hashlib
import os
import stat

from cryptography.exceptions import InvalidSignature
from zog.host_identify import initialization, signatures
from .state_contract import (ACCOUNTS, PATHS, canonical, decode, digest, fields,
                             header, identifier, require, sha, validate)
from .state_io import publish

PLAN = "zog-retained-managed-migration-plan"
JOURNAL = "zog-retained-managed-migration-journal"
RECEIPT = "zog-retained-managed-identity-consumption"
FILE = "retained-managed-identity.json"
DOMAIN = b"zog-retained-managed-identity-consumption-v1\0"
CORE = {"identity.pem", "binding.json", "key.lock"}
SIDE = {"mirror-role.json", "mirror-role.lock", "primary-origin.json"}
ALLOWED = CORE | SIDE | {"registry-ca.pem"}
STAGES = ["legacy-service-fenced", "source-witness-retained",
          "identity-moved-and-verified", "installation-state-committed"]
LIMIT = 32768
OWNER = ACCOUNTS["users"]["host-discover"]
UID, GID = OWNER["uid"], OWNER["gid"]


def check(ok, detail):
    require(ok, "retained-managed", detail)


def inode(st):
    return [st.st_dev, st.st_ino]


def _root_record(fd, mode=0o600):
    st = os.fstat(fd)
    check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
          and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (0, 0, mode)
          and 0 < st.st_size <= 65536
          and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY,
          "protected read-only record required")
    raw = os.pread(fd, st.st_size + 1, 0)
    after = os.fstat(fd)
    check(len(raw) == st.st_size and
          (st.st_size, st.st_mtime_ns, st.st_ctime_ns) ==
          (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
          "record changed")
    value = decode(raw)
    check(canonical(value) == raw, "record is not canonical")
    return value


def _dir(fd, uid, gid):
    st = os.fstat(fd)
    check(stat.S_ISDIR(st.st_mode)
          and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (uid, gid, 0o700),
          "unsafe identity directory")
    return st


def _entry(fd, name, uid, gid, device, *, metadata_only=False):
    flags = os.O_NOFOLLOW | os.O_CLOEXEC
    flags |= os.O_PATH if metadata_only else os.O_RDONLY | os.O_NONBLOCK
    handle = os.open(name, flags, dir_fd=fd)
    try:
        st = os.fstat(handle)
        check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1
              and st.st_dev == device
              and (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (uid, gid, 0o600)
              and 0 <= st.st_size <= LIMIT, "unsafe identity entry")
        item = {"inode": inode(st), "size": st.st_size}
        data = None
        if not metadata_only:
            data = os.read(handle, LIMIT + 1)
            after = os.fstat(handle)
            check(len(data) == st.st_size and
                  (st.st_mtime_ns, st.st_ctime_ns, st.st_size) ==
                  (after.st_mtime_ns, after.st_ctime_ns, after.st_size),
                  "identity entry changed")
            item["sha256"] = hashlib.sha256(data).hexdigest()
        check(inode(os.stat(name, dir_fd=fd, follow_symlinks=False)) == item["inode"],
              "identity entry replaced")
        return item, data
    finally:
        os.close(handle)


def observe_identity(fd, uid, gid, host_id, fingerprint):
    """Root may observe metadata, binding, CA and sidecars, never key bytes."""
    identifier(host_id)
    sha(fingerprint)
    directory = _dir(fd, uid, gid)
    names = set(os.listdir(fd))
    check(CORE <= names <= ALLOWED, "unexpected identity inventory")
    entries = {}
    for name in sorted(names):
        item, data = _entry(fd, name, uid, gid, directory.st_dev,
                            metadata_only=name == "identity.pem")
        if name == "binding.json":
            check(decode(data) == {"host_id": host_id, "fingerprint": fingerprint},
                  "retained public binding differs")
        if name == "identity.pem":
            check(item["size"] > 0, "empty private key")
        entries[name] = item
    check(set(os.listdir(fd)) == names and inode(_dir(fd, uid, gid)) == inode(directory),
          "identity directory changed")
    return {"identity_inode": inode(directory), "uid": uid, "gid": gid,
            "entries": entries}


def _stable(witness):
    return {**witness, "entries": {k: v for k, v in witness["entries"].items()
                                   if k not in SIDE}}


def _continuity(source, final, method):
    check(method in ("rename", "cross-device-copy"), "unknown move method")
    check(set(source["entries"]) == set(final["entries"]), "identity inventory differs")
    same = source["identity_inode"][0] == final["identity_inode"][0]
    check(same == (method == "rename"), "wrong filesystem transition")
    if same:
        check(source["identity_inode"] == final["identity_inode"], "original directory not retained")
    for name, old in source["entries"].items():
        new = final["entries"][name]
        check(old["size"] == new["size"] and old.get("sha256") == new.get("sha256"),
              "retained file content witness differs")
        if same:
            check(old["inode"] == new["inode"], "original inode not retained")
        else:
            check(old["inode"][0] == source["identity_inode"][0]
                  and new["inode"][0] == final["identity_inode"][0]
                  and old["inode"] != new["inode"], "cross-device witness differs")


def _load_service_key(fd, host_id, fingerprint):
    uid, gid = os.geteuid(), os.getegid()
    check(uid != 0, "private key access requires the non-root identity owner")
    before = observe_identity(fd, uid, gid, host_id, fingerprint)
    lock = os.open("key.lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        check(inode(os.fstat(lock)) == before["entries"]["key.lock"]["inode"],
              "retained lock substituted")
        fcntl.flock(lock, fcntl.LOCK_EX)
        check(observe_identity(fd, uid, gid, host_id, fingerprint) == before,
              "identity changed before key read")
        item, pem = _entry(fd, "identity.pem", uid, gid,
                           before["identity_inode"][0])
        key = initialization.decode_key(pem)
        check(item["inode"] == before["entries"]["identity.pem"]["inode"]
              and signatures.fingerprint(key.public_key()) == fingerprint
              and observe_identity(fd, uid, gid, host_id, fingerprint) == before,
              "key or binding differs from retained fingerprint")
        return key, before
    finally:
        os.close(lock)


def _binding(bundle, pin):
    validate(bundle)
    b = bundle["bootstrap"]
    i = b["initialization"]
    header(pin, "zog-managed-station-binding",
           "host_id fingerprint installation_id state_volume_id authority_id registry_id origin station_key_id")
    for field in ("host_id", "installation_id", "state_volume_id", "authority_id"):
        identifier(pin[field])
    sha(pin["fingerprint"])
    sha(pin["station_key_id"])
    check(b["mode"] == "existing" and bundle["installation"]["operation"] == "migration"
          and bundle["installation"]["schema"] == 2
          and bundle["installation"]["installation_mode"] == "non-resident"
          and len(b["registries"]) == 1 and b["registries"][0]["role"] == "control"
          and pin["host_id"] == i["expected_host_uuid"]
          and pin["fingerprint"] == i["expected_fingerprint"]
          and pin["station_key_id"] != pin["fingerprint"]
          and pin["installation_id"] == b["installation_id"]
          and pin["state_volume_id"] == b["state"]["state_volume_id"]
          and pin["authority_id"] == b["control_authority"]["authority_id"]
          and pin["registry_id"] == b["control_authority"]["registry_id"] == b["registries"][0]["registry_id"]
          and pin["origin"] == b["registries"][0]["origin"] == signatures.origin(pin["origin"]),
          "independent station/installation binding differs")
    return {**pin, "authorization_id": i["authorization_id"],
            "bundle_sha256": digest(bundle),
            "filesystem_uuid": b["state"]["filesystem_uuid"],
            "partition_partuuid": b["state"]["partition_partuuid"],
            "storage_backend": b["state"].get("storage_backend", "volume")}


def _plan(plan, binding, approved_sha):
    header(plan, PLAN, "migration_id binding source move public_key")
    identifier(plan["migration_id"])
    sha(approved_sha)
    check(digest(plan) == approved_sha and plan["binding"] == binding,
          "plan differs from independently approved migration")
    check(plan["move"] in ("rename", "cross-device-copy"), "unknown move method")
    pub = signatures.public_key(plan["public_key"])
    check(signatures.fingerprint(pub) == binding["fingerprint"], "original public key differs")
    return pub


def proof(identity_fd, plan_fd, approved_sha, *, phase, journal_sha256=None):
    """Run as original/final service account, with a root-selected plan FD."""
    plan = _root_record(plan_fd)
    check(digest(plan) == approved_sha, "plan digest differs")
    b = plan["binding"]
    _plan(plan, b, approved_sha)
    key, witness = _load_service_key(identity_fd, b["host_id"], b["fingerprint"])
    if phase == "source":
        check(journal_sha256 is None and witness == plan["source"],
              "source proof not bound to original witness")
    else:
        check(phase == "final", "unknown proof phase")
        sha(journal_sha256)
        check((witness["uid"], witness["gid"]) == (UID, GID), "wrong final owner")
    body = {"phase": phase, "plan_sha256": approved_sha,
            "journal_sha256": journal_sha256, "witness": witness}
    return {"body": body, "signature": base64.b64encode(
        key.sign(DOMAIN + canonical(body))).decode("ascii")}


def _verify_proof(pub, value, phase, plan_sha, journal_sha, witness):
    fields(value, "body signature")
    expected = {"phase": phase, "plan_sha256": plan_sha,
                "journal_sha256": journal_sha, "witness": witness}
    check(value["body"] == expected, "proof binds different witness or transaction")
    try:
        raw = base64.b64decode(value["signature"], validate=True)
        check(len(raw) == 64 and base64.b64encode(raw).decode("ascii") == value["signature"],
              "malformed proof signature")
        pub.verify(raw, DOMAIN + canonical(expected))
    except (ValueError, TypeError, InvalidSignature):
        check(False, "retained key proof failed")


def _selected_identity(context, fd):
    context.recheck()
    home = os.open("host-discover", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                   dir_fd=context.fd)
    try:
        _dir(home, UID, GID)
        selected = os.open("identity", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=home)
        try:
            check(inode(_dir(selected, UID, GID)) == inode(_dir(fd, UID, GID))
                  and os.fstat(selected).st_dev == os.fstat(context.fd).st_dev,
                  "identity not on verified STATE")
        finally:
            os.close(selected)
    finally:
        os.close(home)
    context.recheck()


def receipt_from_fds(context, identity_fd, plan_fd, journal_fd, station_fd,
                     source_proof_fd, final_proof_fd, *, approved_plan_sha256):
    """Root-only candidate issuer; caller holds operations lock, authenticates
    FD origin and completed journal against the real native migration owner.
    No prestart or applying checkpoint is accepted.
    """
    check(os.geteuid() == 0, "root issuer required")
    pin = _root_record(station_fd, 0o444)
    binding = _binding(context.bundle, pin)
    plan = _root_record(plan_fd)
    pub = _plan(plan, binding, approved_plan_sha256)
    journal = _root_record(journal_fd)
    header(journal, JOURNAL, "migration_id plan_sha256 status completed active")
    check(journal["migration_id"] == plan["migration_id"]
          and journal["plan_sha256"] == approved_plan_sha256
          and journal["status"] == "complete" and journal["completed"] == STAGES
          and journal["active"] is None, "migration is not durably complete")
    _selected_identity(context, identity_fd)
    final = observe_identity(identity_fd, UID, GID, binding["host_id"], binding["fingerprint"])
    _continuity(plan["source"], final, plan["move"])
    source_proof = _root_record(source_proof_fd)
    final_proof = _root_record(final_proof_fd)
    journal_sha = digest(journal)
    _verify_proof(pub, source_proof, "source", approved_plan_sha256, None, plan["source"])
    _verify_proof(pub, final_proof, "final", approved_plan_sha256, journal_sha, final)
    _selected_identity(context, identity_fd)
    return {"schema": 1, "kind": RECEIPT, "status": "consumed-retained",
            "binding": binding, "migration_id": plan["migration_id"],
            "plan_sha256": approved_plan_sha256, "journal_sha256": journal_sha,
            "source_proof_sha256": digest(source_proof),
            "final_proof_sha256": digest(final_proof), "move": plan["move"],
            "source": plan["source"], "final": final}


def validate_admission_fds(context, identity_fd, receipt_fd, plan_fd,
                           journal_fd, station_fd, source_proof_fd,
                           final_proof_fd, *, approved_plan_sha256):
    """Root-side read-only revalidation before handing off receipt and STATE.

    The caller must obtain all FDs from the protected selected migration
    directory and hold the same operations lock. Historical completion
    witnesses stay immutable; mutable role sidecars are metadata-checked
    by observe_identity, but not reinterpreted as original key evidence.
    """
    check(os.geteuid() == 0, "root admission required")
    pin = _root_record(station_fd, 0o444)
    binding = _binding(context.bundle, pin)
    plan = _root_record(plan_fd)
    pub = _plan(plan, binding, approved_plan_sha256)
    journal = _root_record(journal_fd)
    header(journal, JOURNAL, "migration_id plan_sha256 status completed active")
    check(journal["migration_id"] == plan["migration_id"]
          and journal["plan_sha256"] == approved_plan_sha256
          and journal["status"] == "complete" and journal["completed"] == STAGES
          and journal["active"] is None, "migration is not durably complete")
    receipt = _root_record(receipt_fd)
    header(receipt, RECEIPT, "status binding migration_id plan_sha256 journal_sha256 source_proof_sha256 final_proof_sha256 move source final")
    source_proof, final_proof = _root_record(source_proof_fd), _root_record(final_proof_fd)
    check(receipt["status"] == "consumed-retained"
          and receipt["binding"] == binding
          and receipt["migration_id"] == plan["migration_id"]
          and receipt["plan_sha256"] == approved_plan_sha256
          and receipt["journal_sha256"] == digest(journal)
          and receipt["source_proof_sha256"] == digest(source_proof)
          and receipt["final_proof_sha256"] == digest(final_proof)
          and receipt["move"] == plan["move"] and receipt["source"] == plan["source"],
          "retained receipt differs from completed migration")
    _continuity(plan["source"], receipt["final"], plan["move"])
    _verify_proof(pub, source_proof, "source", approved_plan_sha256, None, plan["source"])
    _verify_proof(pub, final_proof, "final", approved_plan_sha256, digest(journal), receipt["final"])
    _selected_identity(context, identity_fd)
    live = observe_identity(identity_fd, UID, GID, binding["host_id"], binding["fingerprint"])
    check(_stable(live) == _stable(receipt["final"]), "retained identity witness changed")
    _selected_identity(context, identity_fd)
    return {"receipt_sha256": digest(receipt), "host_id": binding["host_id"],
            "fingerprint": binding["fingerprint"], "service_key_verified": False,
            "managed_admission_authorized": False}


def publish_receipt(parent_fd, receipt):
    """Call only inside the protected installer lock after receipt_from_fds."""
    check(os.geteuid() == 0, "root issuer required")
    _dir(parent_fd, 0, 0)
    check(receipt.get("kind") == RECEIPT and receipt.get("status") == "consumed-retained",
          "not a retained consumption receipt")
    publish(parent_fd, FILE, canonical(receipt), 0o600)


def load_retained_managed_fd(identity_fd, receipt_fd, *, bundle, station_binding):
    """Service-account consumer candidate. Root must revalidate the completed
    transaction and supply authenticated read-only FDs on each admission.
    """
    binding = _binding(bundle, station_binding)
    record = _root_record(receipt_fd)
    header(record, RECEIPT, "status binding migration_id plan_sha256 journal_sha256 source_proof_sha256 final_proof_sha256 move source final")
    check(record["status"] == "consumed-retained" and record["binding"] == binding,
          "foreign retained managed receipt")
    identifier(record["migration_id"])
    for name in ("plan_sha256", "journal_sha256", "source_proof_sha256", "final_proof_sha256"):
        sha(record[name])
    _continuity(record["source"], record["final"], record["move"])
    check((os.geteuid(), os.getegid()) == (UID, GID), "wrong consumer account")
    with initialization.directory_fd(PATHS["identity_directory"]) as selected:
        check(inode(os.fstat(selected)) == inode(os.fstat(identity_fd)),
              "selected identity path substituted")
        key, witness = _load_service_key(identity_fd, binding["host_id"], binding["fingerprint"])
        check(_stable(witness) == _stable(record["final"]),
              "retained identity substituted")
        with initialization.directory_fd(PATHS["identity_directory"]) as current:
            check(inode(os.fstat(current)) == inode(os.fstat(identity_fd)),
                  "identity path substituted during load")
        return key, {"host_id": binding["host_id"], "fingerprint": binding["fingerprint"]}
