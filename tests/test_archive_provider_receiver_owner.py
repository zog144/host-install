"""Offline signed archive receiver source tests using pinned canonical protocol."""
import copy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from zog.host_identify import archive_credentials as ac
from zog.host_identify import credential_delivery as cd
from zog.host_identify import signatures
from zog.host_install.archive_provider_receiver import OfflineArchiveReceiver, ReceiverHold

URL = "https://registry.example.invalid/.well-known/zog/credential-delivery/v1"
ISSUER = "https://registry.example.invalid"


def context(tmp_path):
    path = tmp_path / "owner"
    path.mkdir(mode=0o700)
    (path / "archive-provider.lock").write_bytes(b"")
    (path / "archive-provider.lock").chmod(0o600)
    parent = path.stat()
    original = (path / "archive-provider.lock").stat()
    marker = {"schema": "zog-archive-provider-lock-identity-v1",
              "root_device": parent.st_dev, "root_inode": parent.st_ino,
              "lock_device": original.st_dev, "lock_inode": original.st_ino}
    (path / "archive-provider-lock-identity.json").write_text(
        json.dumps(marker))
    (path / "archive-provider-lock-identity.json").chmod(0o600)
    host_key = Ed25519PrivateKey.generate()
    authority_key = Ed25519PrivateKey.generate()
    scope = {
        "schema": ac.PROVIDER_SCOPE_SCHEMA,
        "host_id": str(uuid.uuid4()),
        "host_fingerprint": signatures.fingerprint(host_key.public_key()),
        "installation_id": str(uuid.uuid4()),
        "state_volume_id": str(uuid.uuid4()),
        "registry_id": "registry-a",
        "provider_id": "upstream-a",
        "provider_origin": "https://upstream.example.invalid",
        "provider_role": ac.PROVIDER_ROLE,
        "role_revision": 4,
        "collections": ["sources"],
        "operations": ["fetch"],
        "provider_credential_id": "upstream-token",
        "credential_revision": 7,
    }
    return path, scope, host_key, authority_key


def signed_authorization(scope, key, now, *, status="approved", revision=3):
    authorization = {
        "schema": cd.AUTHORIZATION_SCHEMA,
        "issuer": ISSUER,
        **ac.provider_binding(scope),
        "credential_revision": scope["credential_revision"],
        "authorization_id": str(uuid.uuid4()),
        "revision": revision,
        "status": status,
        "approved_at": now - 10,
        "revoked_at": now if status == "revoked" else None,
        "expires_at": now + 3600,
    }
    return authorization, cd.sign_authorization(authorization, key)


def request(scope, authorization, host_key, now):
    value = {
        "schema": cd.REQUEST_SCHEMA,
        **ac.provider_binding(scope),
        "credential_revision": scope["credential_revision"],
        "authorization_id": authorization["authorization_id"],
        "authorization_revision": authorization["revision"],
        "request_id": str(uuid.uuid4()),
        "action": "deliver",
        "previous_delivery_id": None,
        "created_at": now - 1,
        "expires_at": now + 60,
    }
    cd.validate_request(value, authorization, now=now)
    msg = signatures.sign(URL, cd.canonical(value), host_key, value["host_id"],
                          now=datetime.fromtimestamp(now, timezone.utc),
                          nonce="K" * 24)
    return value, msg


def fixtures(tmp_path):
    path, scope, host, authority = context(tmp_path)
    now = int(time.time())
    a, envelope = signed_authorization(scope, authority, now)
    req, msg = request(scope, a, host, now)
    receiver = OfflineArchiveReceiver(path, enabled=True)
    args = {
        "scope": scope, "expected_scope": copy.deepcopy(scope),
        "signed_authorization": envelope,
        "authority_public_key": authority.public_key(),
        "expected_issuer": ISSUER, "url": URL, "method": "POST",
        "headers": dict(msg.headers), "body": msg.body,
        "host_public_key": host.public_key(), "now": now,
    }
    return path, receiver, args, a, authority, req


def test_disabled_and_signed_claim_persists_no_secrets(tmp_path):
    path, receiver, args, _, _, request_value = fixtures(tmp_path)
    with pytest.raises(ReceiverHold, match="disabled"):
        OfflineArchiveReceiver(path).claim(**args)
    assert receiver.claim(**args)["status"] == "claimed"
    stored = (path / "archive-provider-ledger.json").read_text()
    assert request_value["request_id"] in stored
    assert "secret" not in stored
    assert (path / "archive-provider-ledger.json").stat().st_mode & 0o777 == 0o600
    with pytest.raises(ReceiverHold, match="incomplete"):
        OfflineArchiveReceiver(path, enabled=True).claim(**args)


@pytest.mark.parametrize("field,replacement", [
    ("host_id", lambda: str(uuid.uuid4())),
    ("installation_id", lambda: str(uuid.uuid4())),
    ("state_volume_id", lambda: str(uuid.uuid4())),
    ("registry_id", lambda: "wrong-registry"),
    ("provider_origin", lambda: "https://bad.example.invalid"),
    ("role_revision", lambda: 5),
    ("collections", lambda: ["unselected"]),
    ("provider_role", lambda: "issuer"),
    ("credential_revision", lambda: 8),
])
def test_destination_mismatch_denied(tmp_path, field, replacement):
    path, receiver, args, *_ = fixtures(tmp_path)
    args["expected_scope"][field] = replacement()
    with pytest.raises((ReceiverHold, ac.ArchiveCredentialPolicyError)):
        receiver.claim(**args)
    assert not (path / "archive-provider-ledger.json").exists()


def test_wrong_authority_tamper_wrong_http_signature_denied(tmp_path):
    path, receiver, args, *_ = fixtures(tmp_path)
    altered = dict(args)
    altered["authority_public_key"] = Ed25519PrivateKey.generate().public_key()
    with pytest.raises((ValueError, ReceiverHold)):
        receiver.claim(**altered)
    altered = dict(args)
    altered["body"] = bytes(args["body"]) + b" "
    with pytest.raises((ValueError, ReceiverHold)):
        receiver.claim(**altered)
    assert not (path / "archive-provider-ledger.json").exists()


def test_one_time_delivery_and_restart_fail_closed(tmp_path):
    path, receiver, args, auth, authority, req = fixtures(tmp_path)
    receiver.claim(**args)
    delivery = {
        "schema": cd.DELIVERY_SCHEMA, "request_id": req["request_id"],
        "delivery_id": str(uuid.uuid4()),
        "authorization_id": auth["authorization_id"],
        "authorization_revision": auth["revision"],
        "credential_id": auth["credential_id"],
        "credential_revision": auth["credential_revision"],
        "consumer": "archive-mirror",
        "purpose": "archive-mirror-upstream-fetch",
        "issued_at": args["now"] - 1,
        "expires_at": args["now"] + 60,
        "secret_format": "base64",
        "secret": "dGVzdC1zZWNyZXQ=",
    }
    signed = cd.sign_delivery(delivery, authority)
    dargs = {k: args[k] for k in (
        "scope", "expected_scope", "signed_authorization",
        "authority_public_key", "expected_issuer", "now")}
    dargs.update(request=req, signed_delivery=signed)
    assert receiver.verify_and_record_delivery(**dargs)["status"] == "delivered"
    assert "dGVzdC1zZWNyZXQ=" not in (path / "archive-provider-ledger.json").read_text()
    with pytest.raises(ReceiverHold, match="missing or interrupted"):
        OfflineArchiveReceiver(path, enabled=True).verify_and_record_delivery(**dargs)
    with pytest.raises(ReceiverHold, match="incomplete"):
        OfflineArchiveReceiver(path, enabled=True).claim(**args)
    forged = copy.deepcopy(signed)
    forged["delivery"]["secret"] = "YXR0YWNr"
    with pytest.raises((ValueError, ReceiverHold)):
        receiver.verify_and_record_delivery(**{**dargs, "signed_delivery": forged})


def test_missing_replaced_lock_and_bad_file_mode_hold(tmp_path):
    path, receiver, args, *_ = fixtures(tmp_path)
    lock = path / "archive-provider.lock"
    lock.rename(path / "renamed.lock")
    with pytest.raises(OSError):
        receiver.claim(**args)
    (path / "archive-provider.lock").write_bytes(b"")
    (path / "archive-provider.lock").chmod(0o644)
    with pytest.raises(ReceiverHold, match="unsafe permissions"):
        receiver.claim(**args)


def test_signed_revocation_persists_through_restart(tmp_path):
    path, receiver, args, auth, key, req = fixtures(tmp_path)
    receiver.claim(**args)
    newer = dict(auth)
    newer["status"] = "revoked"
    newer["revision"] = auth["revision"] + 1
    newer["revoked_at"] = args["now"]
    envelope = cd.sign_authorization(newer, key)
    rev_args = {k: args[k] for k in (
        "scope", "expected_scope", "authority_public_key", "expected_issuer", "now")}
    rev_args["signed_authorization"] = envelope
    assert receiver.hold_revoked(**rev_args)["status"] == "revocation-hold-durable"
    assert json.loads((path / "archive-provider-ledger.json").read_text())["revoked"] is True
    with pytest.raises(ReceiverHold, match="revoked ledger"):
        OfflineArchiveReceiver(path, enabled=True).claim(**args)
    with pytest.raises((ValueError, ReceiverHold)):
        receiver.hold_revoked(**{**rev_args, "signed_authorization": args["signed_authorization"]})


def test_receipt_requires_independent_witness_and_terminal_request_cannot_reopen(tmp_path):
    path, receiver, args, auth, authority, req = fixtures(tmp_path)
    receiver.claim(**args)
    delivered = {
        "schema": cd.DELIVERY_SCHEMA, "request_id": req["request_id"],
        "delivery_id": str(uuid.uuid4()),
        "authorization_id": auth["authorization_id"],
        "authorization_revision": auth["revision"],
        "credential_id": auth["credential_id"],
        "credential_revision": auth["credential_revision"],
        "consumer": "archive-mirror",
        "purpose": "archive-mirror-upstream-fetch",
        "issued_at": args["now"] - 1, "expires_at": args["now"] + 60,
        "secret_format": "base64", "secret": "dGVzdA==",
    }
    signed = cd.sign_delivery(delivered, authority)
    dargs = {k: args[k] for k in (
        "scope", "expected_scope", "signed_authorization",
        "authority_public_key", "expected_issuer", "now")}
    receiver.verify_and_record_delivery(
        **dargs, request=req, signed_delivery=signed)
    receipt = {
        "schema": cd.RECEIPT_SCHEMA, **ac.provider_binding(args["scope"]),
        "credential_revision": req["credential_revision"],
        "authorization_id": req["authorization_id"],
        "authorization_revision": req["authorization_revision"],
        "request_id": req["request_id"],
        "delivery_id": delivered["delivery_id"],
        "receipt_id": str(uuid.uuid4()),
        "outcome": "installed",
        "installed_at": args["now"],
    }
    # Installation handoff must commit DURABLY before any consumer mutation;
    # the source-only receipt test simulates that committed transition.
    assert receiver.begin_install_handoff(
        request=req, delivery=delivered)["status"] == "installation-uncertain"
    rargs = dict(receipt=receipt, request=req,
                 delivery=delivered, now=args["now"])
    with pytest.raises(ReceiverHold, match="missing independent"):
        receiver.record_receipt(**rargs)
    with pytest.raises(ReceiverHold, match="witness denied"):
        receiver.record_receipt(**rargs,
                                verify_installed_receipt=lambda *_: False)
    assert receiver.record_receipt(
        **rargs, verify_installed_receipt=lambda *_: True
    )["status"] == "receipt-durable"
    # Re-signed request with an unused nonce still cannot consume the same
    # request identity once the installation was acknowledged.
    with pytest.raises(ReceiverHold, match="nonce replay"):
        OfflineArchiveReceiver(path, enabled=True).claim(**args)
    assert (path / "archive-provider-ledger.json").exists()


def test_missing_original_marker_is_hard_hold(tmp_path):
    path, receiver, args, *_ = fixtures(tmp_path)
    marker = path / "archive-provider-lock-identity.json"
    marker.rename(path / "marker-retained")
    with pytest.raises(OSError):
        receiver.claim(**args)
    assert not (path / "archive-provider-ledger.json").exists()


def test_marker_replacement_during_claim_prevents_receipt(tmp_path, monkeypatch):
    path, receiver, args, *_ = fixtures(tmp_path)
    original = receiver._persist
    changed = []
    def replace_before_publish(fd, lock, marker, state):
        if not changed:
            changed.append(True)
            name = path / "archive-provider-lock-identity.json"
            name.rename(path / "original-marker-retained")
            name.write_bytes((path / "original-marker-retained").read_bytes())
            name.chmod(0o600)
        return original(fd, lock, marker, state)
    monkeypatch.setattr(receiver, "_persist", replace_before_publish)
    with pytest.raises(ReceiverHold, match="writer identity replaced"):
        receiver.claim(**args)
    assert changed
    assert not (path / "archive-provider-ledger.json").exists()


@pytest.mark.parametrize("case", ["restart", "revocation", "approval-advance"])
def test_historical_ack_with_current_signed_authority(tmp_path, case):
    import base64
    import hashlib
    from cryptography.hazmat.primitives import serialization
    from zog.host_install import archive_provider_protected_ipc as ipc
    path, receiver, args, auth, authority, req = fixtures(tmp_path)
    receiver.claim(**args)
    scope = ac.provider_scope(args["scope"])
    policy = {
        "schema":ipc.POLICY_SCHEMA,
        **{k:scope[k] for k in ("host_id","registry_id","scope_id",
             "installation_id","state_volume_id","consumer","purpose",
             "credential_revision")},
        "authority_revision":auth["revision"], "app_uid":os.getuid(),
        "app_gid":os.getgid(), "app_pid":os.getpid(),
        "app_source_sha256":"sha256:"+"c"*64,
        "boot_id":str(uuid.uuid4()), "invocation_id":str(uuid.uuid4()),
    }
    delivery = {
        "schema":cd.DELIVERY_SCHEMA, "request_id":req["request_id"],
        "delivery_id":str(uuid.uuid4()), "authorization_id":auth["authorization_id"],
        "authorization_revision":auth["revision"], "credential_id":auth["credential_id"],
        "credential_revision":auth["credential_revision"], "consumer":ipc.CONSUMER,
        "purpose":ipc.PURPOSE, "issued_at":args["now"]-1,
        "expires_at":args["now"]+60, "secret_format":"base64",
        "secret":"dGVzdC1zZWNyZXQ=",
    }
    transfer = {
        "schema":ipc.TRANSFER_SCHEMA, "action":"deliver",
        **{k:policy[k] for k in ipc._TRANSFER_POLICY_FIELDS},
        "request_id":req["request_id"], "delivery_id":delivery["delivery_id"],
    }
    signed = cd.sign_delivery(delivery, authority)
    dargs = {k:args[k] for k in ("scope","expected_scope","signed_authorization",
                                "authority_public_key","expected_issuer","now")}
    receiver.verify_and_record_delivery(**dargs,request=req,signed_delivery=signed,
        original_policy=policy,original_transfer=transfer)
    stored = path/"archive-provider-ledger.json"
    initial = json.loads(stored.read_text())["original_ack_evidence"][req["request_id"]]
    assert initial["transfer"] == transfer
    assert initial["verified_at"] == args["now"]
    assert initial["signed_delivery_sha256"] == hashlib.sha256(ipc._canonical(signed)).hexdigest()
    assert initial["signed_authorization_sha256"] == hashlib.sha256(ipc._canonical(args["signed_authorization"])).hexdigest()
    assert delivery["secret"] not in stored.read_text()
    with pytest.raises(ReceiverHold,match="original signed delivery differs"):
        receiver.begin_install_handoff(request=req,delivery=delivery)
    changed = dict(delivery, secret="YWx0ZXJlZA==")
    with pytest.raises(ReceiverHold,match="original signed delivery differs"):
        receiver.begin_install_handoff(request=req,delivery=changed,
            signed_delivery=cd.sign_delivery(changed,authority))
    receiver.begin_install_handoff(request=req,delivery=delivery,signed_delivery=signed)
    # Simulate restart after the original signed delivery has expired.
    receiver = OfflineArchiveReceiver(path, enabled=True)
    current = dict(policy,boot_id=str(uuid.uuid4()),invocation_id=str(uuid.uuid4()))
    newer = dict(auth)
    oargs = {k:dargs[k] for k in ("scope","expected_scope","authority_public_key",
                                 "expected_issuer")}
    oargs["now"] = args["now"] + 120
    kind = "installed"
    if case != "restart":
        newer["revision"] += 1
        current["authority_revision"] += 1
    if case == "revocation":
        kind = "revoked"
        newer.update(status="revoked",revoked_at=oargs["now"])
    oargs["signed_authorization"] = cd.sign_authorization(newer,authority)
    if case == "revocation":
        receiver.hold_revoked(**oargs)
    elif case == "approval-advance":
        assert receiver.refresh_observation_authority(**oargs,policy=current)["native_accepted"] is False
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    nonce = str(uuid.uuid4())
    def sign(**changes):
        body = {"schema":ipc.ACK_SCHEMA,"kind":kind,
                **{k:current[k] for k in ("host_id","registry_id","scope_id",
                    "installation_id","state_volume_id","boot_id","invocation_id",
                    "credential_revision","authority_revision","app_source_sha256")},
                "request_id":transfer["request_id"],"delivery_id":transfer["delivery_id"],
                "sequence":3,"fresh_nonce":nonce,
                "witness":{"status":kind,"installed_bytes_verified":kind=="installed"}}
        body.update(changes)
        return {**body,"signature_ed25519":base64.b64encode(
            key.sign(ipc.ACK_DOMAIN+ipc._canonical(body))).decode("ascii")}
    opts = dict(**oargs,policy=current,expected_kind=kind,fresh_nonce=nonce,
                minimum_sequence=3,attester_public_key=public)
    before = stored.read_bytes()
    assert receiver.verify_ack_observation(ack=sign(),**opts)=={
        "status":"verified-"+kind+"-observation-no-redelivery","sequence":3}
    assert stored.read_bytes() == before
    state = json.loads(before)
    assert state["original_ack_evidence"][req["request_id"]] == initial
    assert state["phase"] == ("revoked" if case=="revocation" else "installing")
    assert state["receipt_id"] is None
    assert state["canonical"]["requests"][0]["authorization_revision"] == auth["revision"]
    for changes in ({"host_id":str(uuid.uuid4())},{"registry_id":"foreign"},
                    {"credential_revision":current["credential_revision"]+1},
                    {"boot_id":policy["boot_id"]},{"invocation_id":policy["invocation_id"]},
                    {"delivery_id":str(uuid.uuid4())},{"sequence":2}):
        with pytest.raises(ipc.ArchiveIpcHold):
            receiver.verify_ack_observation(ack=sign(**changes),**opts)
    with pytest.raises((ReceiverHold,ValueError)):
        receiver.verify_ack_observation(ack=sign(),**{
            **opts,"signed_authorization":cd.sign_authorization(newer,Ed25519PrivateKey.generate())})
    # A current-policy reconstruction cannot replace the original transfer.
    with pytest.raises(ipc.ArchiveIpcHold):
        ipc.verify_native_signed_ack(sign(),policy=current,
            transfer={**transfer,"boot_id":current["boot_id"],
                      "invocation_id":current["invocation_id"],
                      "authority_revision":current["authority_revision"]},
            expected_kind=kind,fresh_nonce=nonce,minimum_sequence=3,
            attester_public_key=public,original_evidence=initial,
            current_authorization=newer,owner_ledger=state)
    with pytest.raises((ReceiverHold,ValueError)):
        receiver.begin_install_handoff(request=req,delivery=delivery)
    assert stored.read_bytes() == before


def test_historical_ack_requires_all_protected_inputs():
    from zog.host_install import archive_provider_protected_ipc as ipc
    with pytest.raises(ipc.ArchiveIpcHold):
        ipc.validate_original_ack_evidence(None)
