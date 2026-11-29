"""Disabled archive-provider protected-process FD/peer/receipt source contract.

No socket listener, secret transfer service, real provider credential or STATE
mutation. Linux-only synthetic source functions; native root-control + host-
install must separately pin sender and consumer process/UID/installation.
"""
from __future__ import annotations
import array
import base64
import fcntl
import hashlib
import json
import os
import re
import socket
import stat
import struct
import uuid
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

POLICY_SCHEMA = "zog-archive-provider-protected-ipc-policy-v1"
TRANSFER_SCHEMA = "zog-archive-provider-fd-handoff-v1"
ACK_SCHEMA = "zog-archive-provider-native-ack-v1"
ACK_DOMAIN = b"zog-archive-provider-native-ack-v1\0"
PURPOSE = "archive-mirror-upstream-fetch"
CONSUMER = "archive-mirror"
MAX_SECRET = 65536
MAX_CONTROL = 4096
_SHA = re.compile(r"sha256:[0-9a-f]{64}\Z")
_H64 = re.compile(r"[0-9a-f]{64}\Z")
_FIELDS = frozenset({
    "schema", "consumer", "purpose", "host_id", "installation_id",
    "state_volume_id", "registry_id", "scope_id", "credential_revision", "authority_revision",
    "app_uid", "app_gid", "app_pid", "app_source_sha256",
    "boot_id", "invocation_id"
})
_TRANSFER_FIELDS = frozenset({
    "schema", "host_id", "registry_id", "scope_id", "request_id", "delivery_id",
    "installation_id", "state_volume_id", "boot_id", "invocation_id",
    "credential_revision", "authority_revision", "action", "purpose", "consumer"
})
_ACK_FIELDS = frozenset({
    "schema", "kind", "host_id", "registry_id", "scope_id", "request_id", "delivery_id",
    "installation_id", "state_volume_id", "boot_id", "invocation_id",
    "credential_revision", "authority_revision", "app_source_sha256", "sequence",
    "fresh_nonce", "witness", "signature_ed25519",
})


class ArchiveIpcHold(ValueError):
    pass


def _hold():
    raise ArchiveIpcHold("protected archive-provider IPC unavailable or uncertain")


def _uuid(value):
    try:
        return type(value) is str and str(uuid.UUID(value)) == value
    except (TypeError, ValueError, AttributeError):
        return False


def _canonical(item):
    return json.dumps(item, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def validate_policy(policy):
    if (type(policy) is not dict or set(policy) != _FIELDS
            or policy["schema"] != POLICY_SCHEMA
            or policy["consumer"] != CONSUMER or policy["purpose"] != PURPOSE
            or any(not _uuid(policy[k]) for k in
                   ("host_id", "installation_id", "state_volume_id",
                    "boot_id", "invocation_id"))
            or not isinstance(policy["registry_id"], str)
            or not policy["registry_id"]
            or not isinstance(policy["scope_id"], str)
            or not _H64.fullmatch(policy["scope_id"])  # protected scope fingerprint
            or type(policy["credential_revision"]) is not int
            or policy["credential_revision"] < 1
            or type(policy["authority_revision"]) is not int
            or policy["authority_revision"] < 1
            or type(policy["app_uid"]) is not int or policy["app_uid"] < 1
            or type(policy["app_gid"]) is not int or policy["app_gid"] < 1
            or type(policy["app_pid"]) is not int or policy["app_pid"] < 1
            or type(policy["app_source_sha256"]) is not str
            or not _SHA.fullmatch(policy["app_source_sha256"])):
        _hold()
    return policy


def validate_transfer(transfer, policy, *, handoff_state):
    policy = validate_policy(policy)
    if (type(transfer) is not dict or set(transfer) != _TRANSFER_FIELDS
            or transfer["schema"] != TRANSFER_SCHEMA
            or transfer["action"] != "deliver" or
            transfer["consumer"] != CONSUMER or transfer["purpose"] != PURPOSE
            or not _uuid(transfer["request_id"]) or
            not _uuid(transfer["delivery_id"])):
        _hold()
    for key in ("host_id", "registry_id", "scope_id", "installation_id", "state_volume_id",
                "boot_id", "invocation_id", "credential_revision", "authority_revision"):
        if transfer[key] != policy[key]:
            _hold()
    # Receipt comes from protected receiving owner's durable pre-install fence;
    # gateway JSON and a caller-supplied boolean are NOT native authority.
    if (type(handoff_state) is not dict or
            handoff_state.get("status") != "installing" or
            handoff_state.get("request_id") != transfer["request_id"] or
            handoff_state.get("delivery_id") != transfer["delivery_id"] or
            handoff_state.get("revoked") is not False):
        _hold()
    return transfer


def peer_from_kernel(sock, policy):
    """Kernel SO_PEERCRED only, not a caller-written claimed UID/GID."""
    policy=validate_policy(policy)
    if (sock.family != socket.AF_UNIX
            or (sock.type & 0xf) != socket.SOCK_SEQPACKET):
        _hold()
    try:
        packed=sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                               struct.calcsize("3i"))
        pid,uid,gid=struct.unpack("3i",packed)
    except (OSError, ValueError, struct.error):
        _hold()
    if (pid,uid,gid)!=(policy["app_pid"],policy["app_uid"],
                       policy["app_gid"]):
        _hold()
    # Native installer must additionally bind PID start time, cgroup,
    # source executable hash, unit InvocationID and socket inode.
    return {"pid":pid, "uid":uid, "gid":gid}


def check_sealed_secret_fd(fd):
    """Accept only a private sealed finite anonymous memfd, never a path."""
    try:
        info=os.fstat(fd)
        seals=fcntl.fcntl(fd, fcntl.F_GET_SEALS)
        required=(fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK |
                  fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
        name=os.readlink(f"/proc/self/fd/{fd}")
    except (OSError, ValueError):
        _hold()
    if (not stat.S_ISREG(info.st_mode)
            or not 1 <= info.st_size <= MAX_SECRET
            or info.st_nlink != 0
            or seals & required != required
            or not name.startswith("/memfd:")):
        _hold()
    return info.st_size


def send_synthetic_fd_once(sock, *, fd, transfer, policy, handoff_state):
    """Source test only: one SCM_RIGHTS FD, after the original durable intent.

    Native production code MUST NOT call this as an RPC method. It must verify
    original installed policy/boot/peer/ledger before transferring even 1 byte.
    """
    validate_transfer(transfer,policy,handoff_state=handoff_state)
    peer_from_kernel(sock,policy)
    check_sealed_secret_fd(fd)
    raw=_canonical(transfer)
    if len(raw)>MAX_CONTROL:
        _hold()
    try:
        n=sock.sendmsg([raw],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,
                              array.array("i",[fd]))])
    except OSError:
        _hold()
    if n!=len(raw):
        _hold()
    return {"status":"fd-dispatched-unconfirmed",
            "delivery_id":transfer["delivery_id"]}


def receive_synthetic_fd(sock, *, policy, handoff_state):
    """One bounded FD; close every received FD on a denial or parse failure."""
    peer_from_kernel(sock,policy)
    fds=[]
    try:
        control,data,flags,address = None,None,None,None
        data,control,flags,address=sock.recvmsg(
            MAX_CONTROL+1,socket.CMSG_SPACE(16*array.array("i").itemsize),
            getattr(socket,"MSG_CMSG_CLOEXEC",0))
        for level,kind,body in control:
            if level != socket.SOL_SOCKET or kind != socket.SCM_RIGHTS:
                _hold()
            ints=array.array("i")
            ints.frombytes(body[:len(body)//ints.itemsize*ints.itemsize])
            fds.extend(ints)
        if (flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                or not 0<len(data)<=MAX_CONTROL or len(fds)!=1):
            _hold()
        def unique(pairs):
            result={}
            for k,v in pairs:
                if k in result:_hold()
                result[k]=v
            return result
        transfer=json.loads(data,object_pairs_hook=unique,
                            parse_constant=lambda _: _hold())
        if _canonical(transfer)!=data:
            _hold()
        validate_transfer(transfer,policy,handoff_state=handoff_state)
        check_sealed_secret_fd(fds[0])
        return transfer,fds.pop(0)
    except (OSError, ValueError, TypeError, UnicodeError):
        _hold()
    finally:
        for fd in fds:
            os.close(fd)


ORIGINAL_EVIDENCE_SCHEMA = "zog-archive-provider-original-ack-evidence-v1"
_STABLE_FIELDS = ("host_id", "registry_id", "scope_id", "installation_id",
                  "state_volume_id", "consumer", "purpose")
_BINDING_FIELDS = ("host_id", "host_fingerprint", "installation_id",
                   "state_volume_id", "registry_id", "credential_id",
                   "consumer", "purpose")
_TRANSFER_POLICY_FIELDS = (*_STABLE_FIELDS, "boot_id", "invocation_id",
                           "credential_revision", "authority_revision")


def _same(left, right, fields):
    return all(k in left and k in right and type(left[k]) is type(right[k])
               and left[k] == right[k] for k in fields)


def _validate_original_transfer(transfer, policy):
    validate_policy(policy)
    if (type(transfer) is not dict or set(transfer) != _TRANSFER_FIELDS
            or transfer["schema"] != TRANSFER_SCHEMA
            or transfer["action"] != "deliver"
            or not _uuid(transfer["request_id"])
            or not _uuid(transfer["delivery_id"])
            or not _same(transfer, policy, _TRANSFER_POLICY_FIELDS)):
        _hold()


def _sha256(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def validate_original_ack_evidence(evidence):
    """Validate a secret-free retained reference, NOT its protected provenance."""
    if (type(evidence) is not dict or set(evidence) != {
            "schema", "policy", "transfer", "transfer_sha256",
            "binding", "authorization_id", "signed_delivery_sha256",
            "signed_authorization_sha256", "verified_at"}
            or evidence["schema"] != ORIGINAL_EVIDENCE_SCHEMA):
        _hold()
    original = validate_policy(evidence["policy"])
    transfer = evidence["transfer"]
    _validate_original_transfer(transfer, original)
    binding = evidence["binding"]
    if (type(binding) is not dict or set(binding) != set(_BINDING_FIELDS)
            or not _same(binding, original, ("host_id","registry_id",
                "installation_id","state_volume_id","consumer","purpose"))
            or type(binding["host_fingerprint"]) is not str
            or not _H64.fullmatch(binding["host_fingerprint"])
            or type(binding["credential_id"]) is not str
            or not binding["credential_id"]
            or not _uuid(evidence["authorization_id"])
            or type(evidence["verified_at"]) is not int
            or evidence["verified_at"] < 1
            or any(type(evidence[k]) is not str or not _H64.fullmatch(evidence[k])
                   for k in ("transfer_sha256","signed_delivery_sha256",
                             "signed_authorization_sha256"))
            or evidence["transfer_sha256"] != _sha256(transfer)):
        _hold()
    return evidence


def capture_original_ack_evidence(*, policy, transfer, verified_authorization,
                                  verified_delivery, signed_authorization,
                                  signed_delivery, verified_at):
    """Call ONLY at original verified delivery under the protected owner lock.

    The receiver must have authenticated both signed envelopes, current role,
    original request and protected original process policy before calling.
    Persist the reference before allowing any FD side effect; never reconstruct
    it on recovery. The actual signed envelopes require separate protected
    custody; only their commitments, not plaintext, belong in this ledger.
    """
    _validate_original_transfer(transfer, policy)
    a, d = verified_authorization, verified_delivery
    if (type(a) is not dict or type(d) is not dict
            or type(signed_authorization) is not dict or type(signed_delivery) is not dict
            or signed_authorization.get("authorization") != a
            or signed_delivery.get("delivery") != d
            or a.get("status") != "approved"
            or not _same(a, policy, ("host_id","registry_id","installation_id",
                       "state_volume_id","consumer","purpose","credential_revision"))
            or type(a.get("revision")) is not int or a["revision"] != policy["authority_revision"]
            or not _same(d, transfer, ("request_id","delivery_id","consumer",
                                       "purpose","credential_revision"))
            or not _same(d, a, ("authorization_id","credential_id"))
            or type(d.get("authorization_revision")) is not int
            or d["authorization_revision"] != a["revision"]
            or not set(_BINDING_FIELDS) <= set(a)):
        _hold()
    result = {
        "schema": ORIGINAL_EVIDENCE_SCHEMA,
        "policy": dict(policy), "transfer": dict(transfer),
        "transfer_sha256": _sha256(transfer),
        "binding": {k:a[k] for k in _BINDING_FIELDS},
        "authorization_id": a["authorization_id"],
        "signed_delivery_sha256": _sha256(signed_delivery),
        "signed_authorization_sha256": _sha256(signed_authorization),
        "verified_at": verified_at,
    }
    return validate_original_ack_evidence(result)


def _verify_historical_context(transfer, policy, kind, evidence, authorization, ledger):
    # All three inputs must come from independent protected owner custody.
    # This source predicate does not authenticate their provenance by shape.
    evidence = validate_original_ack_evidence(evidence)
    original = evidence["policy"]
    _validate_original_transfer(transfer, original)
    if (not _same(transfer, evidence["transfer"], _TRANSFER_FIELDS)
            or _sha256(transfer) != evidence["transfer_sha256"]
            or not _same(original, policy, _STABLE_FIELDS)
            or type(authorization) is not dict or type(ledger) is not dict
            or not _same(authorization, evidence["binding"], _BINDING_FIELDS)
            or authorization.get("authorization_id") != evidence["authorization_id"]
            or type(authorization.get("revision")) is not int
            or authorization["revision"] != policy["authority_revision"]
            or type(authorization.get("credential_revision")) is not int
            or authorization["credential_revision"] != policy["credential_revision"]
            or policy["authority_revision"] < original["authority_revision"]
            or policy["credential_revision"] < original["credential_revision"]):
        _hold()
    canonical = ledger.get("canonical")
    if (type(canonical) is not dict
            or not _same(canonical, evidence["binding"], _BINDING_FIELDS)
            or canonical.get("authorization_id") != evidence["authorization_id"]
            or type(canonical.get("authorization_revision")) is not int
            or canonical["authorization_revision"] != policy["authority_revision"]
            or type(canonical.get("credential_revision")) is not int
            or canonical["credential_revision"] != policy["credential_revision"]
            or canonical.get("authorization_status") != authorization.get("status")
            or type(canonical.get("requests")) is not list):
        _hold()
    if any(type(row) is not dict for row in canonical["requests"]):
        _hold()
    rows = [row for row in canonical["requests"]
            if row.get("request_id") == transfer["request_id"]]
    if (len(rows) != 1
            or not _same(rows[0], transfer, ("delivery_id","credential_revision"))
            or type(rows[0].get("authorization_revision")) is not int
            or rows[0]["authorization_revision"] != original["authority_revision"]
            or rows[0].get("status") not in ("delivered","installed")
            or ledger.get("request_id") != transfer["request_id"]
            or ledger.get("delivery_id") != transfer["delivery_id"]):
        _hold()
    if kind == "installed":
        # Re-observation is not a new installation at the current revision.
        if (authorization.get("status") != "approved"
                or ledger.get("revoked") is not False
                or ledger.get("phase") not in ("installing","installed")
                or policy["credential_revision"] != original["credential_revision"]):
            _hold()
    elif (kind != "revoked" or authorization.get("status") != "revoked"
            or ledger.get("revoked") is not True or ledger.get("phase") != "revoked"
            or policy["authority_revision"] <= original["authority_revision"]):
        _hold()


def verify_native_signed_ack(ack, *, policy, transfer, expected_kind,
                             fresh_nonce, minimum_sequence, attester_public_key,
                             original_evidence=None, current_authorization=None,
                             owner_ledger=None):
    """Validate separately signed installed-byte or revocation observation.

    A signed acknowledgement is NOT authority to retry or move a secret FD.
    Native attester key/sequence must come from protected host-install state.
    Changed context requires all three protected historical/current inputs.
    The same-context compatibility path is a synthetic #58 predicate only.
    Neither path establishes native custody or authorizes receipt promotion.
    """
    validate_policy(policy)
    if (type(ack) is not dict or set(ack) != _ACK_FIELDS
            or expected_kind not in ("installed", "revoked")
            or ack["schema"] != ACK_SCHEMA or ack["kind"] != expected_kind
            or not _uuid(fresh_nonce) or ack["fresh_nonce"] != fresh_nonce
            or type(minimum_sequence) is not int or minimum_sequence < 1
            or type(ack["sequence"]) is not int
            or ack["sequence"] < minimum_sequence
            or type(ack["witness"]) is not dict
            or ack["witness"] != {"status":expected_kind,
                                 "installed_bytes_verified":expected_kind=="installed"}
            or type(attester_public_key) is not bytes
            or len(attester_public_key) != 32):
        _hold()
    # The signed observation binds CURRENT protected policy, not old boot
    # or authority. Historical credential continuity is checked separately.
    for key in ("host_id", "registry_id", "scope_id", "installation_id",
                "state_volume_id", "boot_id", "invocation_id",
                "credential_revision", "authority_revision", "app_source_sha256"):
        if type(ack[key]) is not type(policy[key]) or ack[key]!=policy[key]:
            _hold()
    if original_evidence is None and current_authorization is None and owner_ledger is None:
        # Retain the exact #58 source regression behavior; never use this
        # compatibility branch for native acknowledgement reconciliation.
        _validate_original_transfer(transfer, policy)
    else:
        _verify_historical_context(transfer, policy, expected_kind,
                                   original_evidence, current_authorization,
                                   owner_ledger)
    for key in ("request_id", "delivery_id"):
        if ack[key]!=transfer[key]:
            _hold()
    try:
        signature=base64.b64decode(ack["signature_ed25519"],validate=True)
        if (len(signature)!=64 or base64.b64encode(signature).decode("ascii")
                != ack["signature_ed25519"]):
            _hold()
        Ed25519PublicKey.from_public_bytes(attester_public_key).verify(
            signature,ACK_DOMAIN+_canonical({
                k:v for k,v in ack.items() if k!="signature_ed25519"}))
    except (InvalidSignature,ValueError,TypeError):
        _hold()
    return {"status":"verified-"+expected_kind+"-observation-no-redelivery",
            "sequence":ack["sequence"]}


def verify_disabled_source_policy_compatibility(source_policy, ipc_policy):
    """Original PR22 disabled v1 admission policy is mandatory and authoritative.

    This stricter source-level peer/FD/signed-ack extension cannot replace it.
    Neither predicate grants native installation, permission or actual delivery.
    """
    from . import archive_provider_ipc_contract as original
    selected=original.validate_policy(source_policy)
    extension=validate_policy(ipc_policy)
    matches={
        "host_id": "host_id",
        "installation_id": "installation_id",
        "state_volume_id": "state_volume_id",
        "scope_id": "scope_id",
        "credential_revision": "credential_revision",
        "authorization_revision": "authority_revision",
        "application_uid": "app_uid",
        "application_gid": "app_gid",
    }
    if (any(selected[k] != extension[v] for k,v in matches.items()) or
            selected["consumer_source_sha256"] !=
                extension["app_source_sha256"].removeprefix("sha256:") or
            selected["consumer"] != extension["consumer"] or
            selected["purpose"] != extension["purpose"] or
            selected["enabled"] is not False or
            selected["native_accepted"] is not False):
        _hold()
    return {"status": "disabled-v1-and-signed-ack-extension-consistent",
            "native_accepted": False}
