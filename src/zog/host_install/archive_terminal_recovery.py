"""Offline installer-side original terminal receipt reconciliation.

The application owner must independently prove committed application state.
No application publication, receipt fabrication, credential FD or transport.
This is a candidate for a fresh disposable binding only.
"""
import copy
import hashlib
import json
import os

from . import archive_ack_recovery as journal
from . import archive_provider_receiver as receiver
from . import archive_provider_protected_ipc as ipc
from zog.host_identify import credential_delivery as cd, archive_credentials as ac

INTENT="archive-terminal-recovery.json"
OWNER="archive-provider-ledger.json"
SCHEMA="zog-archive-terminal-recovery-v1"


def publish_exact(fd,name,before,after,guard):
    """Only complete matching temporary successor can be recovered.

    Keep the synced descriptor open across rename; never remove an
    uncertain or foreign temp. No rollback or recreation of a lost ledger.
    """
    temp="."+name+".terminal-pending"
    raw=ipc._canonical(after)
    journal.need(len(raw)<=receiver.MAX_LEDGER,"oversized terminal publication")
    guard()
    current=receiver._read(fd,name,sync=True)
    journal.need(current in (before,after),"foreign terminal publication target")
    if current==after:
        journal.need(receiver._read(fd,temp) is None,"conflicting terminal temporary entry")
        os.fsync(fd);guard()
        return
    try:
        member=os.open(temp,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|
                       os.O_CLOEXEC,0o600,dir_fd=fd)
        created=True
    except FileExistsError:
        member=os.open(temp,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        created=False
    try:
        receiver._named_fd(fd,temp,member)
        if created:
            remaining=memoryview(raw)
            while remaining:
                n=os.write(member,remaining)
                journal.need(n>0,"short terminal publication")
                remaining=remaining[n:]
        def check():
            receiver._named_fd(fd,temp,member)
            journal.need(os.pread(member,receiver.MAX_LEDGER+1,0)==raw,
                         "incomplete or foreign terminal successor")
        check()
        os.fsync(member)
        guard();check()
        journal.need(receiver._read(fd,name)==before,"terminal predecessor changed")
        os.replace(temp,name,src_dir_fd=fd,dst_dir_fd=fd)
        receiver._named_fd(fd,name,member)
        os.fsync(fd)
        guard()
        receiver._named_fd(fd,name,member)
        journal.need(os.pread(member,receiver.MAX_LEDGER+1,0)==raw and
                     receiver._read(fd,name,sync=True)==after,"terminal readback differs")
    finally:os.close(member)


def _recover_original(jnl,*,policy,authority,signer,witness,request,signed_delivery,
            receipt_name,approved_receipt_sha256,_owner_pin_sha256=None):
    """Recover only the actual selected archive writer's original publication.

    The caller supplies the original independently retained receipt digest,
    never a digest measured for the first time during recovery. The original
    scope and delivery are checked under the held owner/application locks.
    No callback override, new credential delivery or historical enrollment.
    """
    from zog.archive_mirror import application_publication_recovery as app
    from zog.archive_mirror import provider_credentials as provider
    scope=copy.deepcopy(authority["scope"])
    selected=ac.provider_scope(scope)
    journal.need(receipt_name==provider.original_receipt_name(
        selected,signed_delivery["delivery"]["delivery_id"]),
        "receipt name differs from original delivery")
    def verify_application(receipt,request,delivery,guard):
        report=app.verify_original_publication(
            receipt,request,delivery,guard,scope=scope,receipt_name=receipt_name,
            enabled=True,finalize_exact_pending=True)
        journal.need(report["status"]=="original-application-publication-verified"
                     and report["scope_id"]==selected["scope_id"]
                     and report["request_id"]==request["request_id"]
                     and report["delivery_id"]==delivery["delivery"]["delivery_id"]
                     and report["receipt_id"]==receipt["receipt_id"]
                     and report["redelivery_authorized"] is False
                     and report["native_accepted"] is False,
                     "original application publication report differs")
    return _recover(jnl,policy=policy,authority=authority,signer=signer,witness=witness,
                    request=request,signed_delivery=signed_delivery,receipt_name=receipt_name,
                    approved_receipt_sha256=approved_receipt_sha256,
                    verify_application=verify_application,owner_pin_sha256=_owner_pin_sha256)


def _recover(jnl,*,policy,authority,signer,witness,request,signed_delivery,
             receipt_name,approved_receipt_sha256,verify_application,owner_pin_sha256=None):
    """Bind a pre-existing authenticated original receipt to the owner row.

    verify_application(receipt, request, signed_delivery, guard) must use
    the exact held app data directory and verify_app_member on every opened
    app file and independently authenticate original request/receipt and
    application publication. It must raise on pending/secret/metadata/
    tombstone ambiguity. No path-based substitute or nested lock allowed.
    The approved receipt hash must originate outside the mutable app tree.
    """
    journal.need(jnl.state_custody is not None and callable(verify_application)
                 and callable(witness),"selected custody and independent application witness required")
    journal.sha(approved_receipt_sha256)
    journal.need(type(receipt_name) is str and receipt_name not in ("",".","..")
                 and "/" not in receipt_name,"invalid original receipt name")
    with jnl._locked() as locked:
        fd,state,evidence,guard=locked
        journal.need(state["phase"] in ("installing","installed") and not state["revoked"],
                     "terminal recovery denied in current owner phase")
        journal.need(journal.digest(signed_delivery)==evidence["signed_delivery_sha256"],
                     "original signed delivery differs")
        delivery=signed_delivery["delivery"]
        journal.need(request["request_id"]==evidence["transfer"]["request_id"] and
                     delivery["delivery_id"]==evidence["transfer"]["delivery_id"] and
                     cd.binding(request)==evidence["binding"],"original receipt binding differs")
        try:
            member=os.open(receipt_name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,
                           dir_fd=guard.app_directory_fd)
        except FileNotFoundError:
            journal.need(False,"original receipt not published; terminal recovery on hold")
        try:
            def read_receipt():
                guard.verify_app_member(member,receipt_name)
                raw=os.pread(member,receiver.MAX_LEDGER+1,0)
                journal.need(0<len(raw)<=receiver.MAX_LEDGER and
                             hashlib.sha256(raw).hexdigest()==approved_receipt_sha256,
                             "original receipt bytes differ")
                receipt=json.loads(raw,object_pairs_hook=receiver._unique)
                journal.need(ipc._canonical(receipt)==raw,"noncanonical original receipt")
                cd.validate_receipt(receipt,request,delivery,now=authority["now"])
                return receipt
            receipt=read_receipt()
            def original_pin():
                if owner_pin_sha256 is not None:
                    from .archive_original_receipt_pin import verify_retained
                    pin=verify_retained(fd,evidence,owner_pin_sha256,approved_receipt_sha256)
                    journal.need(pin["receipt_id"]==receipt["receipt_id"],"original owner receipt ID differs")
            original_pin()
            policy_sha=journal.digest(policy)
            auth_sha=journal.digest(jnl._current(state,evidence,policy,"installed",authority))
            def context():
                auth=jnl._current(state,evidence,policy,"installed",authority)
                journal.need(journal.digest(policy)==policy_sha and journal.digest(auth)==auth_sha,
                             "terminal live context changed")
            def current():
                guard()
                context()
                original_pin()
                journal.need(read_receipt()==receipt,"original receipt changed")
                verify_application(copy.deepcopy(receipt),request,signed_delivery,guard)
                journal.need(read_receipt()==receipt,"application receipt changed during witness")
                context()
                guard()
            current()
            retained=receiver._read(fd,INTENT,sync=True)
            if state["phase"]=="installing":
                after=copy.deepcopy(state)
                after["canonical"]=cd.record_installation(state["canonical"],receipt)
                after["phase"]="installed"
                after["receipt_id"]=receipt["receipt_id"]
                intent=dict(schema=SCHEMA,original_evidence_sha256=journal.digest(evidence),
                            receipt=receipt,receipt_sha256=approved_receipt_sha256,
                            before_sha256=journal.digest(state),after_sha256=journal.digest(after))
                journal.need(retained is None or retained==intent,"foreign terminal intent")
                publish_exact(fd,INTENT,None,intent,current)
            else:
                # Existing historical receipts without an exact intent are
                # not retroactively adopted by this fresh-binding protocol.
                journal.need(type(retained) is dict,"missing original terminal intent")
                journal.exact(retained,"schema original_evidence_sha256 receipt receipt_sha256 before_sha256 after_sha256")
                journal.need(retained["schema"]==SCHEMA and
                             retained["original_evidence_sha256"]==journal.digest(evidence) and
                             retained["receipt"]==receipt and retained["receipt_sha256"]==approved_receipt_sha256 and
                             retained["after_sha256"]==journal.digest(state) and
                             state["receipt_id"]==receipt["receipt_id"],"retained terminal identity differs")
                after=state
                journal.need(receiver._read(fd,"."+OWNER+".terminal-pending") is None and
                             receiver._read(fd,"."+INTENT+".terminal-pending") is None,
                             "conflicting terminal temporary entry")
            # A fresh witness in this invocation is required even after a
            # visible owner rename; old accepted ACKs never authorize commit.
            def witnessed(challenge,number,scope):
                current()
                ack=witness(challenge,number,scope)
                current()
                return ack
            observed=jnl._observe_signer_locked(locked,policy=policy,expected_kind="installed",
                                                authority=authority,signer=signer,witness=witnessed)
            current()
            if state["phase"]=="installing":
                publish_exact(fd,OWNER,state,after,current)
            else:
                journal.need(receiver._load(fd,sync=True)==state,"retained owner state differs")
                os.fsync(fd)
            current()
            journal.need(receiver._load(fd,sync=True)==after,"terminal owner readback differs")
            os.fsync(fd);guard()
            return dict(status="terminal-reconciled-offline-only",receipt_id=receipt["receipt_id"],
                        receipt_sha256=approved_receipt_sha256,sequence=observed["last_accepted"],
                        redelivery_authorized=False,native_accepted=False)
        finally:os.close(member)
