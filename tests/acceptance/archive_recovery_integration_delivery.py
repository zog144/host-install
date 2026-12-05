"""One original application delivery for the disposable supervisor CI fixture.

The trusted fixture owner creates a fresh synthetic binding. PID1 starts the
existing nobody identity, the production original-channel adapter sends one
sealed descriptor, and the real application returns its original receipt on
that same socket. This module never issues a recovery-role grant or signs an
ACK. The missing-receipt case terminates the app at a named publication fault
boundary; it does not replace a production callback or admission guard.
"""
import array
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time
import uuid


APP_UNIT = "zog-archive-recovery-integration-app.service"
ISSUER = "https://registry.example.invalid"
URL = ISSUER + "/.well-known/zog/credential-delivery/v1"
RELEASE = b"original-owner-retained"


def need(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def write_new(path, raw, mode=0o600):
    path = Path(path)
    temporary = path.with_name("." + path.name + "." + uuid.uuid4().hex)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                 os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        os.fchmod(fd, mode)
        remaining = memoryview(raw)
        while remaining:
            count = os.write(fd, remaining)
            need(count > 0, "short fixture write")
            remaining = remaining[count:]
        os.fsync(fd)
    finally:
        os.close(fd)
    # Publish complete bytes once, including the app's readiness input.
    # A pre-existing name is an error, never a fixture reset or replacement.
    try:
        os.link(temporary, path, follow_symlinks=False)
    finally:
        temporary.unlink()
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def manager(*keys):
    result = subprocess.run(
        ["/usr/bin/systemctl", "--no-pager", "--all", "show",
         "--property=" + ",".join(keys), APP_UNIT],
        check=True, text=True, stdout=subprocess.PIPE, timeout=10,
    )
    values = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        need(separator and key not in values, "invalid app manager readback")
        values[key] = value
    need(set(values) == set(keys), "incomplete app manager readback")
    return values


def snapshot(path):
    path = Path(path)
    try:
        info = path.stat(follow_symlinks=False)
    except FileNotFoundError:
        return None
    return dict(path=str(path), device=info.st_dev, inode=info.st_ino,
                sha256=hashlib.sha256(path.read_bytes()).hexdigest())


class CountedSocket:
    """Observe calls on the original socket without changing their contents."""
    def __init__(self, sock):
        self.socket = sock
        self.sendmsg_calls = 0
        self.sent_fds = 0
        self.completed_sends = 0
        self.received_records = 0
        self.received_fds = 0

    def __getattr__(self, name):
        return getattr(self.socket, name)

    def sendmsg(self, buffers, ancillary=(), *args, **kwargs):
        self.sendmsg_calls += 1
        for level, kind, body in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                descriptors = array.array("i")
                descriptors.frombytes(bytes(body))
                self.sent_fds += len(descriptors)
        result = self.socket.sendmsg(buffers, ancillary, *args, **kwargs)
        if result == sum(len(part) for part in buffers):
            self.completed_sends += 1
        return result

    def recvmsg(self, *args, **kwargs):
        result = self.socket.recvmsg(*args, **kwargs)
        data, ancillary, _, _ = result
        self.received_records += bool(data)
        for level, kind, body in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                descriptors = array.array("i")
                descriptors.frombytes(body[:len(body) // descriptors.itemsize * descriptors.itemsize])
                self.received_fds += len(descriptors)
        return result


def _app_identity(supervisor, command, uid, gid):
    expected_command = hashlib.sha256(
        b"\0".join(os.fsencode(part) for part in command) + b"\0"
    ).hexdigest()
    deadline = time.monotonic() + 20
    keys = ("MainPID", "InvocationID", "ControlGroup", "ExecStart", "User", "Group",
            "CapabilityBoundingSet", "AmbientCapabilities", "NoNewPrivileges",
            "PrivateNetwork", "ProtectSystem", "ReadWritePaths", "ActiveState")
    while time.monotonic() < deadline:
        values = manager(*keys)
        pid = int(values["MainPID"])
        if pid:
            try:
                process = supervisor.proc_identity(pid)
            except (OSError, ValueError, supervisor.Hold):
                time.sleep(0.05)
                continue
            need(process["pid"] == pid and process["uid"] == [uid] * 4 and
                 process["gid"] == [gid] * 4, "app identity differs")
            need(process["cmdline_sha256"] == expected_command and
                 process["executable"] == str(Path(command[0]).resolve()),
                 "app executable or fixed command differs")
            need(process["invocation_id"] == values["InvocationID"] and
                 process["cgroup"] == "0::" + values["ControlGroup"] + "\n" and
                 values["ControlGroup"] == "/system.slice/" + APP_UNIT,
                 "app manager invocation differs")
            status = dict(line.split(":", 1) for line in
                          Path(f"/proc/{pid}/status").read_text().splitlines()
                          if ":" in line)
            need(all(int(status[key].strip(), 16) == 0 for key in
                     ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")) and
                 status["NoNewPrivs"].strip() == "1", "app capabilities differ")
            need(values["CapabilityBoundingSet"] == values["AmbientCapabilities"] == "" and
                 values["NoNewPrivileges"] == values["PrivateNetwork"] == "yes" and
                 values["ProtectSystem"] == "strict", "app manager confinement differs")
            return process, values
        need(values["ActiveState"] != "failed", "app service failed before selection")
        time.sleep(0.05)
    raise RuntimeError("app service did not reach its selected invocation")


def _app_exit(expected):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        values = manager("MainPID", "ExecMainStatus", "Result", "SubState")
        if values["MainPID"] == "0" and values["SubState"] in ("exited", "failed", "dead"):
            need(values["ExecMainStatus"] == str(expected), "unexpected app exit status")
            need(values["Result"] == ("success" if expected == 0 else "exit-code"),
                 "unexpected app service result")
            return values
        time.sleep(0.05)
    raise RuntimeError("app service did not terminate within fixture deadline")


def deliver(state_path, supervisor_module, *, app_uid, app_gid, launch_prefix,
            runtime_roots, helper_path, missing_receipt=False):
    """Return original owner context; secret envelopes stay in owner custody.

    Call once for a fresh fixture STATE. Caller owns ACK signer initialization,
    journal initialization and independent per-recovery-process grant selection.
    The returned signed_delivery contains the synthetic secret and must never
    be included in logs or a public report.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from zog.host_identify import archive_credentials as ac, credential_delivery as cd
    from zog.host_identify import signatures
    from zog.host_install import archive_ack_recovery as journal
    from zog.host_install import archive_provider_receiver as receiver
    from zog.host_install import archive_provider_protected_ipc as ipc

    s = supervisor_module
    state = Path(state_path)
    helper_path = Path(helper_path)
    need(os.geteuid() == os.getegid() == 0 and app_uid > 0 and app_gid > 0,
         "original delivery requires trusted owner and nonroot app")
    need(not state.is_symlink() and state.is_dir(), "fresh fixture STATE required")
    need(manager("LoadState")["LoadState"] == "not-found", "fixture app unit already exists")
    need(all(flag in launch_prefix for flag in ("-I", "-S", "-B")), "isolated app interpreter required")
    os.chmod(state, 0o711)
    owner = state / "owner"
    app_root = state / "app"
    app_directory = app_root / "provider-credentials"
    owner.mkdir(mode=0o700)
    app_root.mkdir(mode=0o700)
    app_directory.mkdir(mode=0o700)
    for path in (app_root, app_directory):
        os.chown(path, app_uid, app_gid)
    app_lock = app_directory / "original-application.lock"
    write_new(app_lock, b"")
    os.chown(app_lock, app_uid, app_gid)
    original_lock = (app_lock.stat().st_dev, app_lock.stat().st_ino)
    owner_lock = owner / "archive-provider.lock"
    write_new(owner_lock, b"")
    write_new(owner / "archive-provider-lock-identity.json", canonical(dict(
        schema="zog-archive-provider-lock-identity-v1", root_device=owner.stat().st_dev,
        root_inode=owner.stat().st_ino, lock_device=owner_lock.stat().st_dev,
        lock_inode=owner_lock.stat().st_ino,
    )))
    app_input = state / "original-app-input.json"
    configuration = state / "original-app-configuration.json"
    intent = state / "original-app-intent.json"
    address = state / "original-app.sock"
    command = [*map(str, launch_prefix), str(helper_path), "--app", str(app_input),
               json.dumps(list(map(str, runtime_roots))), str(app_uid), str(app_gid),
               "missing-receipt" if missing_receipt else "complete"]
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(str(address))
    os.chmod(address, 0o666)
    listener.listen(1)
    listener.settimeout(30)
    started = False
    channel = None
    try:
        properties = ["Type=exec", "RemainAfterExit=yes", f"User={app_uid}", f"Group={app_gid}",
                      "CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes",
                      "PrivateNetwork=yes", "PrivateMounts=yes", "PrivateTmp=yes", "ProtectHome=yes",
                      "ProtectSystem=strict", "ReadWritePaths=" + str(app_root), "UMask=0077",
                      "Environment=LC_ALL=C LANG=C",
                      "LimitCORE=0", "TimeoutStartSec=30", "TimeoutStopSec=5", "RuntimeMaxSec=90",
                      "StandardOutput=journal", "StandardError=journal"]
        subprocess.run(["/usr/bin/systemd-run", "--quiet", "--unit=" + APP_UNIT,
                        *("--property=" + value for value in properties), "--", *command],
                       check=True, timeout=35)
        started = True
        app_process, app_manager = _app_identity(s, command, app_uid, app_gid)
        need(app_manager["ReadWritePaths"] == str(app_root), "app writable selection differs")

        roots = [Path(root) / "zog/archive_mirror" for root in runtime_roots]
        packages = [root for root in roots if root.is_dir()]
        need(len(packages) == 1, "ambiguous selected archive source")
        package = packages[0]
        source_inventory = {str(path.relative_to(package)): s.file_hash(path, readonly=True)
                            for path in sorted(package.rglob("*.py"))}
        need(source_inventory, "archive source inventory is empty")
        source_inventory["fixture-entrypoint"] = s.file_hash(helper_path, readonly=True)
        source_digest = "sha256:" + hashlib.sha256(canonical(source_inventory)).hexdigest()

        host_key = Ed25519PrivateKey.generate()
        authority_key = Ed25519PrivateKey.generate()
        scope = dict(schema=ac.PROVIDER_SCOPE_SCHEMA, host_id=str(uuid.uuid4()),
                     host_fingerprint=signatures.fingerprint(host_key.public_key()),
                     installation_id=str(uuid.uuid4()), state_volume_id=str(uuid.uuid4()),
                     registry_id="fixture-registry", provider_id="fixture-upstream",
                     provider_origin="https://upstream.example.invalid", provider_role=ac.PROVIDER_ROLE,
                     role_revision=1, collections=["sources"], operations=["fetch"],
                     provider_credential_id="fixture-provider-token", credential_revision=1)
        selected = ac.provider_scope(scope)
        now = int(time.time())
        authorization = dict(schema=cd.AUTHORIZATION_SCHEMA, issuer=ISSUER,
                             **ac.provider_binding(scope), credential_revision=1,
                             authorization_id=str(uuid.uuid4()), revision=1, status="approved",
                             approved_at=now - 1, revoked_at=None, expires_at=now + 3600)
        signed_authorization = cd.sign_authorization(authorization, authority_key)
        request = dict(schema=cd.REQUEST_SCHEMA, **ac.provider_binding(scope), credential_revision=1,
                       authorization_id=authorization["authorization_id"], authorization_revision=1,
                       request_id=str(uuid.uuid4()), action="deliver", previous_delivery_id=None,
                       created_at=now, expires_at=now + 60)
        cd.validate_request(request, authorization, now=now)
        message = signatures.sign(URL, cd.canonical(request), host_key, scope["host_id"],
                                  now=datetime.fromtimestamp(now, timezone.utc),
                                  nonce=secrets.token_urlsafe(18))
        r = receiver.OfflineArchiveReceiver(owner, enabled=True)
        r.claim(scope=scope, expected_scope=scope, signed_authorization=signed_authorization,
                authority_public_key=authority_key.public_key(), expected_issuer=ISSUER,
                url=URL, method="POST", headers=dict(message.headers), body=message.body,
                host_public_key=host_key.public_key(), now=now)
        policy = dict(schema=ipc.POLICY_SCHEMA,
                      **{key: selected[key] for key in ("host_id", "registry_id", "scope_id",
                         "installation_id", "state_volume_id", "consumer", "purpose", "credential_revision")},
                      authority_revision=1, app_uid=app_uid, app_gid=app_gid,
                      app_pid=app_process["pid"], app_source_sha256=source_digest,
                      boot_id=app_process["boot_id"],
                      invocation_id=str(uuid.UUID(app_process["invocation_id"])))
        delivery = dict(schema=cd.DELIVERY_SCHEMA, request_id=request["request_id"],
                        delivery_id=str(uuid.uuid4()), authorization_id=authorization["authorization_id"],
                        authorization_revision=1, credential_id=selected["credential_id"],
                        credential_revision=1, consumer=selected["consumer"], purpose=selected["purpose"],
                        issued_at=now, expires_at=now + 60, secret_format="base64")
        import base64
        delivery["secret"] = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        signed_delivery = cd.sign_delivery(delivery, authority_key)
        transfer = dict(schema=ipc.TRANSFER_SCHEMA, action="deliver",
                        **{key: policy[key] for key in ipc._TRANSFER_POLICY_FIELDS},
                        request_id=request["request_id"], delivery_id=delivery["delivery_id"])
        r.verify_and_record_delivery(scope=scope, expected_scope=scope,
            signed_authorization=signed_authorization, authority_public_key=authority_key.public_key(),
            expected_issuer=ISSUER, now=now, request=request, signed_delivery=signed_delivery,
            original_policy=policy, original_transfer=transfer)
        original_evidence = json.loads((owner / "archive-provider-ledger.json").read_bytes())[
            "original_ack_evidence"][request["request_id"]]
        write_new(owner / "original-request.json", canonical(request))
        write_new(owner / "original-delivery.json", canonical(signed_delivery))
        endpoint = "https://mirror.example.invalid"
        write_new(configuration, canonical(dict(root=str(app_root), collections=["sources"],
                  host_id=scope["host_id"], intent_file=str(intent), endpoint=endpoint)), 0o644)
        write_new(intent, canonical(dict(version=1, host_id=scope["host_id"], desired=dict(
                  version=1, selected=True, revision=1, endpoint=endpoint,
                  lease_expires_at=now + 900, retain_archives=True))), 0o644)
        metadata = {key: value for key, value in delivery.items() if key not in ("secret", "secret_format")}
        metadata["schema"] = "zog-archive-provider-verified-delivery-metadata-v1"
        write_new(app_input, canonical(dict(configuration=str(configuration), address=str(address),
            scope=scope, authorization=authorization, policy=policy, request=request, metadata=metadata,
            handoff=dict(status="installing", request_id=request["request_id"],
                         delivery_id=delivery["delivery_id"], revoked=False),
            sender=dict(pid=os.getpid(), uid=os.geteuid(), gid=os.getegid()),
            private_owner_envelope=str(owner / "original-delivery.json"))), 0o644)

        conn, _ = listener.accept()
        receipt_pin = None
        with conn:
            conn.settimeout(30)
            counted = CountedSocket(conn)
            peer_selection = dict(process=app_process, socket_identity=s.identity(conn.fileno()),
                                  app_source_sha256=source_digest)
            channel = s.original_channel(r, counted, peer_selection=peer_selection,
                peer_sha256=s.digest(peer_selection), policy=policy, transfer=transfer,
                request=request, signed_delivery=signed_delivery)
            fd = os.memfd_create("original-archive-integration", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
            try:
                raw = cd.secret_bytes(delivery)
                need(os.write(fd, raw) == len(raw), "short original credential memfd")
                fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK |
                            fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
                try:
                    channel.dispatch_once(fd)
                except s.Hold:
                    if not missing_receipt:
                        raise
                need(counted.sendmsg_calls == counted.sent_fds == counted.completed_sends == 1,
                     "original descriptor dispatch count differs")
                try:
                    receipt_pin = channel.retain(now=int(time.time()))
                except (s.Hold, receiver.ReceiverHold, OSError, ValueError):
                    if not missing_receipt:
                        raise
                else:
                    need(not missing_receipt, "fault case unexpectedly published a receipt")
                    need(conn.send(RELEASE) == len(RELEASE), "short app release")
            finally:
                os.close(fd)
            need(counted.received_fds == 0, "app sent an unexpected descriptor")
            need(counted.received_records == (0 if missing_receipt else 1),
                 "original receipt packet count differs")
            _app_exit(73 if missing_receipt else 0)
            channel.close()
            channel = None

        need((app_lock.stat().st_dev, app_lock.stat().st_ino) == original_lock,
             "original application lock changed")
        receipt_path = app_directory / (selected["scope_id"] + "." + delivery["delivery_id"] + ".receipt.json")
        pending = app_directory / (selected["scope_id"] + ".pending.json")
        secret_file = app_directory / (selected["scope_id"] + ".secret")
        need(secret_file.read_bytes() == cd.secret_bytes(delivery), "actual original app bytes differ")
        receipt = None
        receipt_sha256 = None
        if missing_receipt:
            need(pending.is_file() and not receipt_path.exists() and
                 not (owner / "archive-original-receipt-pin.json").exists(),
                 "missing-receipt boundary differs")
        else:
            need(not pending.exists(), "completed app left pending publication")
            receipt_raw = receipt_path.read_bytes()
            receipt = json.loads(receipt_raw)
            receipt_sha256 = hashlib.sha256(receipt_raw).hexdigest()
            need(receipt_sha256 == receipt_pin["receipt_sha256"] and
                 receipt["receipt_id"] == receipt_pin["receipt_id"],
                 "original app receipt differs from original owner pin")
            need(json.loads((owner / "archive-original-receipt-pin.json").read_bytes()) == receipt_pin,
                 "retained original pin differs")
        state_row = json.loads((owner / "archive-provider-ledger.json").read_bytes())
        need(state_row["phase"] == "installing" and len(state_row["canonical"]["requests"]) == 1 and
             state_row["original_ack_evidence"][request["request_id"]] == original_evidence,
             "original owner ledger changed during delivery")
        authority = dict(scope=scope, expected_scope=scope, signed_authorization=signed_authorization,
                         authority_public_key=authority_key.public_key().public_bytes(
                             Encoding.Raw, PublicFormat.Raw).hex(), expected_issuer=ISSUER, now=now)
        # The trusted initializer later imports the real archive witness while
        # creating its fresh journals. Configure its registry, not application
        # functions. The restricted recovery process initializes independently.
        import django
        from django.apps import apps
        from django.conf import settings
        if not settings.configured:
            settings.configure(INSTALLED_APPS=["zog.archive_mirror"], SECRET_KEY="disposable-fixture",
                               ARCHIVE_MIRROR_CONFIGURATION=str(configuration))
        if not apps.ready:
            django.setup()
        return dict(owner_path=owner, app_root=app_root, app_lock=app_lock, scope=scope,
                    policy=policy, authority=authority, request=request, signed_delivery=signed_delivery,
                    original_evidence=original_evidence, receipt_pin=receipt_pin, receipt=receipt,
                    receipt_sha256=receipt_sha256, pending_snapshot=snapshot(pending),
                    delivery_count=counted.sent_fds, app_process=app_process,
                    peer_selection=peer_selection, app_manager=app_manager,
                    transport_counts=dict(sendmsg_calls=counted.sendmsg_calls,
                        credential_fds=counted.sent_fds, completed_sends=counted.completed_sends,
                        receipt_records=counted.received_records, returned_fds=counted.received_fds))
    finally:
        if channel is not None:
            channel.close()
        listener.close()
        if started:
            subprocess.run(["/usr/bin/systemctl", "stop", APP_UNIT], check=False, timeout=15)
            subprocess.run(["/usr/bin/systemctl", "reset-failed", APP_UNIT], check=False,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)


def _app(input_path, roots, uid, gid, fault):
    """Fixed nonroot unit entry; never accepts a key or credential in JSON."""
    need(os.geteuid() == uid and os.getegid() == gid and uid > 0 and gid > 0,
         "nonroot app identity unavailable")
    need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
         "isolated app entry required")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines()
                  if ":" in line)
    need(all(int(status[key].strip(), 16) == 0 for key in
             ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")), "app retained capabilities")
    sys.path[:] = roots
    deadline = time.monotonic() + 30
    path = Path(input_path)
    while not path.exists():
        need(time.monotonic() < deadline, "original app input unavailable")
        time.sleep(0.05)
    info = json.loads(path.read_bytes())
    try:
        fd = os.open(info["private_owner_envelope"], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except PermissionError:
        pass
    else:
        os.close(fd)
        raise RuntimeError("app can open original owner secret envelope")
    import django
    from django.conf import settings
    settings.configure(INSTALLED_APPS=["zog.archive_mirror"], SECRET_KEY="disposable-fixture",
                       ARCHIVE_MIRROR_CONFIGURATION=info["configuration"])
    django.setup()
    from zog.archive_mirror import provider_credentials as provider, provider_fd_adapter as adapter
    need(fault in ("complete", "missing-receipt"), "unknown application fault boundary")
    if fault == "missing-receipt":
        boundary = provider._publish_original_receipt.__code__
        def interrupt(frame, event, _argument):
            if event == "call" and frame.f_code is boundary:
                # Actual pending, secret and metadata are already fsynced.
                # No receipt/pin is fabricated; process loss releases its lock.
                os._exit(73)
            return interrupt
        sys.settrace(interrupt)
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as sock:
        sock.settimeout(30)
        sock.connect(info["address"])
        try:
            result = adapter.receive_verified_fd(sock, policy=info["policy"], selected_sender=info["sender"],
                scope=info["scope"], authorization=info["authorization"], request=info["request"],
                delivery_metadata=info["metadata"], handoff_state=info["handoff"], enabled=True)
        finally:
            sys.settrace(None)
        need(fault == "complete" and result["status"] == "installed-unattested",
             "unexpected application publication result")
        # The real writer has returned and released its original lock. Keep
        # this exact peer alive until the owner completes original-channel
        # retention, without an additional socket or inherited rendezvous FD.
        need(sock.recv(64) == RELEASE, "original owner did not retain publication")


if __name__ == "__main__":
    try:
        need(len(sys.argv) == 7 and sys.argv[1] == "--app", "fixed application entry required")
        _app(sys.argv[2], json.loads(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), sys.argv[6])
    except Exception as error:
        print("ZOG_ARCHIVE_ORIGINAL_APP_HOLD", type(error).__name__, flush=True)
        raise SystemExit(74)
