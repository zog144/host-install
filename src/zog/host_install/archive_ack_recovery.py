"""Receiving-owner archive ACK journal, offline integration only.

The original one-transfer ledger is never reset or edited by this journal.
Use the existing owner locks plus independent native app-lock/STATE/process
and runtime guards. Root-control owns durable signer sequence reservation.
No transport, secret FD, credential installation, or receipt promotion API.
"""
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
import stat
import uuid

from . import archive_provider_protected_ipc as ipc
from . import archive_provider_receiver as receiver
from zog.host_identify import credential_delivery as cd

SCHEMA = "zog-archive-ack-observation-journal-v1"
NAME = "archive-ack-observations.json"
MAX_EVENTS = 32
MAX_SEQUENCE = (1 << 63) - 1


def need(condition, reason):
    if not condition:
        raise receiver.ReceiverHold(reason)


def digest(value):
    return hashlib.sha256(ipc._canonical(value)).hexdigest()


def exact(value, keys):
    need(type(value) is dict and set(value) == set(keys.split()),
         "invalid ACK journal fields")


def sequence(value):
    need(type(value) is int and 0 <= value <= MAX_SEQUENCE,
         "invalid ACK sequence")
    return value


def uuid_text(value):
    need(ipc._uuid(value), "invalid ACK challenge")


def sha(value):
    need(type(value) is str and len(value) == 64 and
         all(c in "0123456789abcdef" for c in value), "invalid ACK digest")


def read(fd, *, sync=False):
    # Reject FIFO/device/symlink/hardlink and noncanonical or changing bytes.
    try:
        member = os.open(NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                         os.O_CLOEXEC, dir_fd=fd)
    except FileNotFoundError:
        return None
    try:
        before = receiver._safe_fd(member)
        receiver._named_fd(fd,NAME,member)
        need(0 < before.st_size <= receiver.MAX_LEDGER and
             before.st_dev == os.fstat(fd).st_dev, "invalid journal backing/size")
        raw = bytearray()
        while len(raw) <= receiver.MAX_LEDGER:
            chunk = os.read(member, min(8192, receiver.MAX_LEDGER+1-len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        def witness(st):
            return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_nlink,
                    st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        if sync:os.fsync(member)
        receiver._named_fd(fd,NAME,member)
        named = os.stat(NAME, dir_fd=fd, follow_symlinks=False)
        need(witness(before) == witness(os.fstat(member)) == witness(named)
             and len(raw) == before.st_size, "ACK journal replaced while reading")
        value = json.loads(raw, object_pairs_hook=receiver._unique)
        need(ipc._canonical(value) == raw, "noncanonical ACK journal")
        return value
    except (ValueError, TypeError, UnicodeError) as exc:
        raise receiver.ReceiverHold("invalid protected ACK journal") from exc
    finally:
        os.close(member)


def original(state):
    need(state is not None and state["phase"] in ("installing", "installed", "revoked")
         and state["request_id"] is not None, "no selected original transfer")
    evidence = state.get("original_ack_evidence", {}).get(state["request_id"])
    ipc.validate_original_ack_evidence(evidence)
    need(evidence["transfer"]["delivery_id"] == state["delivery_id"],
         "original delivery differs")
    rows=[r for r in state["canonical"]["requests"] if r["request_id"]==state["request_id"]]
    need(len(rows)==1 and rows[0]["delivery_id"]==state["delivery_id"],
         "original terminal row differs")
    row=rows[0]
    need(row["receipt_id"]==state["receipt_id"] and
         ((state["phase"]=="installing" and row["status"]=="delivered" and state["receipt_id"] is None)
          or (state["phase"]=="installed" and row["status"]=="installed" and state["receipt_id"] is not None)
          or (state["phase"]=="revoked" and row["status"] in ("delivered","installed"))),
         "inconsistent retained terminal receipt")
    return evidence


def inode(fd):
    st = os.fstat(fd)
    return [st.st_dev, st.st_ino]


class ObservationJournal:
    """Fresh isolated binding only; migration of older high-water is separate.

    The independently retained pin contains the original owner directory,
    lock and lock-marker identities, original evidence digest and attester
    public-key digest. Native verify_custody must check those original
    identities, full ancestor/STATE and original app-lock custody throughout
    the operation; verify_live must independently check selected live
    process/runtime, current signed authority and signer admission, never
    accept caller boolean claims. No caller-selected CLI exists.
    """
    def __init__(self, owner, pin, *, attester_public_key,
                 verify_custody, verify_live, custody=None):
        need(type(owner) is receiver.OfflineArchiveReceiver and owner.enabled is True,
             "selected offline owner required")
        exact(pin, "schema root lock marker original_evidence_sha256 attester_sha256")
        need(type(pin["schema"]) is int and pin["schema"] == 1, "invalid custody pin")
        for k in ("root","lock","marker"):
            need(type(pin[k]) is list and len(pin[k]) == 2 and
                 all(type(n) is int and n >= 0 for n in pin[k]) and pin[k][1] > 0,
                 "invalid original owner identity")
        sha(pin["original_evidence_sha256"])
        sha(pin["attester_sha256"])
        need(type(attester_public_key) is bytes and len(attester_public_key) == 32 and
             hashlib.sha256(attester_public_key).hexdigest() == pin["attester_sha256"],
             "foreign attester pin")
        need(callable(verify_custody) and callable(verify_live), "independent native guards required")
        self.owner, self.pin = owner, json.loads(ipc._canonical(pin))
        self.key, self.custody, self.live = attester_public_key, verify_custody, verify_live
        if custody is not None:
            from .archive_state_lock_custody import StateLockCustody
            need(type(custody) is StateLockCustody and
                 custody.pin["owner"]==str(owner.directory),"foreign STATE custody selection")
            row=custody.pin["identities"][custody.pin["owner"]]
            need([row["dev"],row["ino"]]==self.pin["root"],"owner custody pin differs")
        self.state_custody=custody

    @contextmanager
    def _locked(self):
        fds = self.owner._open()
        try:
            with (self.state_custody.hold(fds) if self.state_custody is not None
                  else nullcontext(lambda:None)) as app_guard:
                def guard():
                    self.owner._guard(*fds)
                    need([inode(f) for f in fds] ==
                         [self.pin[k] for k in ("root","lock","marker")],
                         "protected original owner inode differs")
                    app_guard()
                    self.custody()
                    self.owner._guard(*fds)
                if self.state_custody is not None:
                    guard.app_directory_fd=app_guard.app_directory_fd
                    guard.app_lock_fd=app_guard.app_lock_fd
                    guard.verify_app_member=app_guard.verify_app_member
                    guard.verify_signer_state=app_guard.verify_signer_state
                    guard.state_path=app_guard.state_path
                    guard.state_backend=app_guard.state_backend
                guard()
                state = receiver._load(fds[0],sync=True)
                evidence = original(state)
                need(digest(evidence) == self.pin["original_evidence_sha256"],
                     "foreign original delivery")
                yield fds[0], state, evidence, guard
        finally:
            self.owner._close(*fds)

    def _validate(self, value, evidence):
        exact(value, "schema pin_sha256 original_evidence_sha256 last_accepted events")
        need(value["schema"] == SCHEMA and value["pin_sha256"] == digest(self.pin)
             and value["original_evidence_sha256"] == digest(evidence),
             "journal binding changed")
        need(type(value["events"]) is list and len(value["events"]) <= MAX_EVENTS,
             "ACK history bound exhausted")
        high = 0
        seen = set()
        pending = False
        for i, event in enumerate(value["events"]):
            exact(event, "challenge status ack result")
            c = event["challenge"]
            exact(c, "nonce kind policy_sha256 authority_sha256 owner_sha256 minimum_sequence")
            uuid_text(c["nonce"])
            need(c["nonce"] not in seen and c["kind"] in ("installed","revoked")
                 and c["minimum_sequence"] == high+1 and type(c["minimum_sequence"]) is int,
                 "nonmonotonic or duplicate challenge")
            seen.add(c["nonce"])
            for k in ("policy_sha256","authority_sha256","owner_sha256"):
                sha(c[k])
            status = event["status"]
            need(status in ("pending","retired","accepted"), "invalid challenge phase")
            if status == "accepted":
                ack = event["ack"]
                need(type(ack) is dict and set(ack) == ipc._ACK_FIELDS
                     and ack["fresh_nonce"] == c["nonce"] and ack["kind"] == c["kind"]
                     and ack["request_id"] == evidence["transfer"]["request_id"]
                     and ack["delivery_id"] == evidence["transfer"]["delivery_id"]
                     and sequence(ack["sequence"]) >= c["minimum_sequence"],
                     "accepted audit inconsistent")
                # Verify retained signature independently, not historical
                # authority against the current boot or current approval.
                import base64
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
                from cryptography.exceptions import InvalidSignature
                try:
                    signature = base64.b64decode(ack["signature_ed25519"],validate=True)
                    Ed25519PublicKey.from_public_bytes(self.key).verify(signature,
                        ipc.ACK_DOMAIN+ipc._canonical({k:v for k,v in ack.items()
                                                     if k!="signature_ed25519"}))
                except (InvalidSignature, ValueError, TypeError) as exc:
                    raise receiver.ReceiverHold("retained ACK signature differs") from exc
                high = ack["sequence"]
                need(event["result"] == {"status":"verified-"+c["kind"]+
                     "-observation-no-redelivery","sequence":high},
                     "accepted ACK audit result differs")
            else:
                need(event["ack"] is None and event["result"] is None,
                     "unaccepted challenge contains accepted result")
                if status == "pending":
                    need(i == len(value["events"])-1 and not pending, "multiple pending challenges")
                    pending = True
        need(sequence(value["last_accepted"]) == high, "ACK high-water differs from retained audit")
        return value

    def _load(self, fd, evidence):
        value = read(fd)
        need(value is not None, "missing selected ACK journal; do not reconstruct")
        return self._validate(value,evidence)

    def _save(self, fd, value, evidence, guard):
        self._validate(value,evidence)
        guard()
        receiver._write(fd, NAME, value,guard=guard)  # one atomic replacement + parent fsync
        guard()
        need(read(fd) == value, "ACK journal readback differs")

    def initialize_fresh(self, *, verify_unused_signer):
        """Explicit one-time initialization, never a legacy upgrade or reset."""
        need(callable(verify_unused_signer), "independent zero-history signer proof required")
        with self._locked() as (fd,state,evidence,guard):
            need(read(fd) is None and state["phase"] == "installing"
                 and state["receipt_id"] is None
                 and len(state["canonical"]["requests"]) == 1,
                 "not a fresh single-transfer installation")
            # Existing native harness journal/audit is never imported or
            # replaced by guessing a starting sequence.
            need(not any(n.startswith("ack-") or n=="witness-context.json"
                         or n.startswith("."+NAME+".") for n in os.listdir(fd)),
                 "existing or uncertain ACK history requires separate reconciliation")
            verify_unused_signer()
            value = dict(schema=SCHEMA,pin_sha256=digest(self.pin),
                         original_evidence_sha256=digest(evidence),last_accepted=0,events=[])
            self._save(fd,value,evidence,guard)
            return self._summary(value,state)

    def _current(self,state,evidence,policy,kind,authority):
        auth, selected = self.owner._observation_authority(state,policy=policy,**authority)
        need(selected==evidence,"original evidence changed")
        ipc._verify_historical_context(evidence["transfer"],policy,kind,evidence,auth,state)
        self.live(policy,auth,kind)
        return auth

    def begin(self, *, policy, expected_kind, authority):
        need(self.state_custody is None,"selected custody requires combined observe")
        with self._locked() as locked:
            return self._begin_locked(*locked,policy=policy,expected_kind=expected_kind,authority=authority)

    def _begin_locked(self,fd,state,evidence,guard,*,policy, expected_kind, authority):
        value=self._load(fd,evidence)
        need(not value["events"] or value["events"][-1]["status"]!="pending",
             "pending challenge requires explicit retirement")
        need(len(value["events"])<MAX_EVENTS and value["last_accepted"]<MAX_SEQUENCE,
             "ACK observation history exhausted")
        auth=self._current(state,evidence,policy,expected_kind,authority)
        challenge=dict(nonce=str(uuid.uuid4()),kind=expected_kind,policy_sha256=digest(policy),
                       authority_sha256=digest(auth),owner_sha256=digest(state),
                       minimum_sequence=value["last_accepted"]+1)
        value["events"].append(dict(challenge=challenge,status="pending",ack=None,result=None))
        self._save(fd,value,evidence,guard)
        return dict(challenge)

    def retire_pending(self):
        """Durably invalidate an uncertain nonce; never roll back high-water.

        Signer must reserve a fresh sequence for the next challenge. It may
        have burned sequence numbers for the retired challenge. No signature
        from that challenge can become accepted after this transition.
        """
        with self._locked() as (fd,state,evidence,guard):
            value=self._load(fd,evidence)
            need(value["events"] and value["events"][-1]["status"]=="pending",
                 "no pending challenge")
            value["events"][-1]["status"]="retired"
            self._save(fd,value,evidence,guard)
            return self._summary(value,state)

    def accept(self, *, ack, policy, expected_kind, authority):
        need(self.state_custody is None,"selected custody requires combined observe")
        with self._locked() as locked:
            return self._accept_locked(*locked,ack=ack,policy=policy,expected_kind=expected_kind,authority=authority)

    def _accept_locked(self,fd,state,evidence,guard,*,ack, policy, expected_kind, authority):
        value=self._load(fd,evidence)
        need(receiver._load(fd)==state,"owner state changed under selected locks")
        need(value["events"] and value["events"][-1]["status"]=="pending",
             "no active challenge; inspect or begin a fresh observation")
        event=value["events"][-1]
        c=event["challenge"]
        auth=self._current(state,evidence,policy,expected_kind,authority)
        need(c["kind"]==expected_kind and c["policy_sha256"]==digest(policy)
             and c["authority_sha256"]==digest(auth) and c["owner_sha256"]==digest(state),
             "challenge context changed; retire and obtain fresh proof")
        result=ipc.verify_native_signed_ack(ack,policy=policy,transfer=evidence["transfer"],
                expected_kind=expected_kind,fresh_nonce=c["nonce"],
                minimum_sequence=c["minimum_sequence"],attester_public_key=self.key,
                original_evidence=evidence,current_authorization=auth,owner_ledger=state)
        sequence(result["sequence"])
        self.live(policy,auth,expected_kind)
        event.update(status="accepted",ack=ack,result=result)
        value["last_accepted"]=result["sequence"]
        self._save(fd,value,evidence,guard)
        return self._summary(value,state)

    def observe(self, *, policy, expected_kind, authority, attest):
        """One guarded observation; the signer callback must not reacquire
        these owner/app locks. A failed callback leaves a durable pending
        challenge for explicit retirement, never a retry of the transfer.
        """
        need(self.state_custody is not None and callable(attest),
             "original STATE/app lock scope and independent signer required")
        with self._locked() as locked:
            challenge=self._begin_locked(*locked,policy=policy,
                         expected_kind=expected_kind,authority=authority)
            ack=attest(dict(challenge))
            locked[-1]()
            return self._accept_locked(*locked,ack=ack,policy=policy,
                         expected_kind=expected_kind,authority=authority)

    def _signer_context(self,locked,challenge,policy,kind,authority):
        fd,state,evidence,guard=locked
        def current():
            guard()
            need(receiver._load(fd,sync=True)==state,"owner state changed")
            value=self._load(fd,evidence)
            need(value["events"] and value["events"][-1]["status"]=="pending"
                 and value["events"][-1]["challenge"]==challenge,
                 "durable pending signer challenge differs")
            auth=self._current(state,evidence,policy,kind,authority)
            need(challenge["policy_sha256"]==digest(policy) and
                 challenge["authority_sha256"]==digest(auth) and
                 challenge["owner_sha256"]==digest(state),"signer context changed")
            guard()
            return auth
        def closed(nonce):
            current()
            value=self._load(fd,evidence)
            need(any(e["challenge"]["nonce"]==nonce and e["status"] in ("accepted","retired")
                     for e in value["events"]),"previous signer nonce not closed")
        return current,closed

    def _bind_signer(self,signer,guard):
        """Join the corrected signer's actual open scope to held owner STATE.

        Independent signer backing/uniqueness observer is still mandatory.
        This creates a per-call adapter, never changes the original signer.
        """
        from pathlib import Path
        need(getattr(signer,"pin",{}).get("schema")=="zog-archive-signer-pin-v2",
             "selected v2 signer required")
        pin=signer.pin
        need(pin["state"]==guard.state_path and pin["backend"]==guard.state_backend
             and signer.public==self.key and callable(signer.custody),
             "signer selection differs from held scope")
        path=Path(pin["directory"])
        need(not path.is_relative_to(self.owner.directory) and
             not Path(self.owner.directory).is_relative_to(path) and
             not path.is_relative_to(Path(self.state_custody.pin["app_lock"]).parent) and
             not Path(self.state_custody.pin["app_lock"]).parent.is_relative_to(path),
             "signer directory aliases owner/application")
        held={}
        def custody(**fds):
            guard.verify_signer_state(**fds)
            signer.custody(**fds)
            guard.verify_signer_state(**fds)
            # Only the four scope descriptors survive each member publication.
            # A transient journal member is closed by the signer on return.
            held.clear();held.update({**fds,"member_fd":None,"member_name":None})
        bound=type(signer)(path,pin,digest(pin),public_key=self.key,verify_custody=custody)
        return bound,held

    def _observe_signer_locked(self,locked,*,policy,expected_kind,authority,signer,witness):
        fd,state,evidence,guard=locked
        signer,held=self._bind_signer(signer,guard)
        challenge=self._begin_locked(*locked,policy=policy,expected_kind=expected_kind,authority=authority)
        current,closed=self._signer_context(locked,challenge,policy,expected_kind,authority)
        auth=current()
        # Trusted adapter supplies exact independently selected signer and
        # key/runtime observer; callback receives the original app data fd
        # and must use verify_app_member on the actual bytes it witnesses.
        def sign(number):
            current()
            # The independent witness returns the exact unsigned payload;
            # this trusted adapter signs using the already held key, not
            # a path reopen or a separately loaded key. No raw key is returned.
            import base64
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            body=witness(dict(challenge),number,guard)
            expected=dict(schema=ipc.ACK_SCHEMA,kind=expected_kind,
                **{k:policy[k] for k in ("host_id","registry_id","scope_id","installation_id",
                    "state_volume_id","boot_id","invocation_id","credential_revision",
                    "authority_revision","app_source_sha256")},
                request_id=evidence["transfer"]["request_id"],delivery_id=evidence["transfer"]["delivery_id"],
                sequence=number,fresh_nonce=challenge["nonce"],
                witness=dict(status=expected_kind,installed_bytes_verified=expected_kind=="installed"))
            need(type(body) is dict and set(body)==ipc._ACK_FIELDS-{"signature_ed25519"}
                 and ipc._canonical(body)==ipc._canonical(expected),
                 "unsigned exact witness payload required")
            current()
            need("key_fd" in held,"missing held signer key")
            guard.verify_signer_state(**held)
            signer.custody(**held)
            key_fd=held["key_fd"];directory_fd=held["directory_fd"]
            receiver._named_fd(directory_fd,"signer-key.raw",key_fd)
            before=os.fstat(key_fd)
            raw=os.pread(key_fd,33,0)
            need(len(raw)==32,"invalid held signer key")
            private=Ed25519PrivateKey.from_private_bytes(raw)
            from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
            need(private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)==self.key,
                 "held signer public identity differs")
            signature=private.sign(ipc.ACK_DOMAIN+ipc._canonical(body))
            receiver._named_fd(directory_fd,"signer-key.raw",key_fd)
            after=os.fstat(key_fd)
            need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
                 (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),
                 "held signer key changed during signature")
            guard.verify_signer_state(**held)
            current()
            return dict(body,signature_ed25519=base64.b64encode(signature).decode("ascii"))
        ack=signer.attest(challenge=challenge,policy=policy,authority=auth,
                 owner_ledger=state,original_transfer=evidence["transfer"],
                 verify_context=current,verify_previous_closed=closed,witness=sign)
        current()
        return self._accept_locked(*locked,ack=ack,policy=policy,
                                   expected_kind=expected_kind,authority=authority)

    def observe_signer(self,*,policy,expected_kind,authority,signer,witness):
        """Root-control signer acquired last; no path-based owner reopen."""
        need(self.state_custody is not None and callable(witness),"selected custody and witness required")
        with self._locked() as locked:
            return self._observe_signer_locked(locked,policy=policy,expected_kind=expected_kind,
                                               authority=authority,signer=signer,witness=witness)

    def recover_signer_publication(self,*,policy,expected_kind,authority,signer):
        """Recover exact complete pre-rename signer successor, no ACK replay.
        Retire the receiver challenge only after the signer barrier returns.
        """
        need(self.state_custody is not None,"selected custody required")
        with self._locked() as locked:
            fd,state,evidence,guard=locked
            value=self._load(fd,evidence)
            need(value["events"] and value["events"][-1]["status"]=="pending","no pending signer challenge")
            challenge=value["events"][-1]["challenge"]
            current,_=self._signer_context(locked,challenge,policy,expected_kind,authority)
            def verify(event):
                auth=current()
                payload=event["payload"]
                need(event["challenge"]==challenge and payload["kind"]==expected_kind and
                     payload["fresh_nonce"]==challenge["nonce"] and
                     payload["request_id"]==evidence["transfer"]["request_id"] and
                     payload["delivery_id"]==evidence["transfer"]["delivery_id"] and
                     payload["sequence"]>=challenge["minimum_sequence"],
                     "foreign signer successor")
                for name in ("host_id","registry_id","scope_id","installation_id","state_volume_id",
                             "boot_id","invocation_id","credential_revision","authority_revision","app_source_sha256"):
                    need(payload[name]==policy[name],"foreign signer successor context")
                if event["ack"] is not None:
                    ipc.verify_native_signed_ack(event["ack"],policy=policy,transfer=evidence["transfer"],
                        expected_kind=expected_kind,fresh_nonce=challenge["nonce"],
                        minimum_sequence=challenge["minimum_sequence"],attester_public_key=self.key,
                        original_evidence=evidence,current_authorization=auth,owner_ledger=state)
                current()
            signer,_=self._bind_signer(signer,guard)
            signer.recover_publication(verify_pending_transition=verify)
            current()
            value["events"][-1]["status"]="retired"
            self._save(fd,value,evidence,guard)
            return self._summary(value,state)

    @staticmethod
    def _summary(value,state):
        return dict(status="observation-journal-only",last_accepted=value["last_accepted"],
                    pending_nonce=(value["events"][-1]["challenge"]["nonce"]
                                   if value["events"] and value["events"][-1]["status"]=="pending" else None),
                    accepted_count=sum(e["status"]=="accepted" for e in value["events"]),
                    retired_count=sum(e["status"]=="retired" for e in value["events"]),
                    receiver_phase=state["phase"],receipt_id=state["receipt_id"],
                    receipt_promotion_authorized=False,redelivery_authorized=False,
                    native_accepted=False)

    def inspect(self):
        with self._locked() as (fd,state,evidence,guard):
            value=self._load(fd,evidence)
            # If replacement was visible but its parent fsync was interrupted,
            # reestablish durability before returning an accepted high-water.
            need(read(fd,sync=True)==value and receiver._load(fd,sync=True)==state,
                 "durable observation readback differs")
            os.fsync(fd)
            guard()
            return self._summary(value,state)
