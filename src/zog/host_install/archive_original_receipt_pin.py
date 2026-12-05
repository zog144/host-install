"""Original-operation receipt pin, never a recovery-time receipt discovery.

Internal source interface for the trusted original delivery owner. The app
must send the canonical receipt over its original authenticated connected
SEQPACKET after publishing it, before retiring pending. No signer key here.
The native supervisor must fence the original channel and runtime; this is
not a listener, a generic receipt import or authorization to send credentials.
"""
import array
import hashlib
import hmac
import json
import os
import socket

from . import archive_ack_recovery as journal
from . import archive_provider_receiver as receiver
from . import archive_provider_protected_ipc as ipc
from .archive_terminal_recovery import publish_exact
from zog.host_identify import credential_delivery as cd

NAME="archive-original-receipt-pin.json"
SCHEMA="zog-archive-original-receipt-pin-v1"
FRAME_SCHEMA="zog-archive-original-receipt-publication-v1"


class OriginalPublicationChannel:
    """One bounded original-time receipt observation on the delivery socket.

    Construct before the original one-time dispatch; keep the SAME object
    and connected socket until receipt reception. Native owner selects and
    authenticates peer process/runtime independently before constructing.
    No reconnect, retry, key access or adoption of an existing receipt.
    """
    def __init__(self, owner, sock, *, policy, transfer, request, signed_delivery):
        self.owner=owner
        self.sock=sock
        self.policy=json.loads(ipc._canonical(policy))
        self.transfer=json.loads(ipc._canonical(transfer))
        self.request=json.loads(ipc._canonical(request))
        self.signed_delivery=json.loads(ipc._canonical(signed_delivery))
        self.pid=os.getpid()
        self.used=False
        self.dispatched=False
        self.peer=ipc.peer_from_kernel(sock,self.policy)
        st=os.fstat(sock.fileno())
        self.socket_identity=(st.st_dev,st.st_ino)
        self._verify_owner()

    def _verify_owner(self):
        status=self.owner.inspect_handoff()
        ipc._validate_original_transfer(self.transfer,self.policy)
        journal.need(status["status"]=="delivered" and status["revoked"] is False
                     and status["request_id"]==self.transfer["request_id"]
                     and status["delivery_id"]==self.transfer["delivery_id"],
                     "original channel requires fresh undisbursed delivery")
        journal.need(self.request["request_id"]==self.transfer["request_id"]
                     and self.signed_delivery["delivery"]["delivery_id"]==self.transfer["delivery_id"],
                     "original receipt channel delivery differs")

    def _verify_socket(self):
        st=os.fstat(self.sock.fileno())
        journal.need(os.getpid()==self.pid and (st.st_dev,st.st_ino)==self.socket_identity
                     and ipc.peer_from_kernel(self.sock,self.policy)==self.peer,
                     "original publication channel changed")

    def dispatch_once(self, fd):
        """Source-only original dispatch, never available from recovery."""
        journal.need(not self.dispatched and not self.used,"original dispatch already attempted")
        self._verify_socket()
        size=ipc.check_sealed_secret_fd(fd)
        original=cd.secret_bytes(self.signed_delivery["delivery"])
        journal.need(size==len(original) and hmac.compare_digest(os.pread(fd,size,0),original),
                     "original sealed delivery bytes differ")
        # Only the fresh delivered->installing transition permits dispatch.
        # An old installing row (including loss before dispatch-fence write)
        # cannot construct or resume an original channel.
        self.owner.begin_install_handoff(request=self.request,
            delivery=self.signed_delivery["delivery"],signed_delivery=self.signed_delivery)
        # Commit a create-once dispatch fence before the side effect. A lost
        # send or process is uncertain; never reconnect or retry it.
        directory,lock,marker=self.owner._open()
        try:
            state=receiver._load(directory,sync=True)
            evidence=journal.original(state)
            journal.need(state["phase"]=="installing" and not state["revoked"]
                         and evidence["transfer"]==self.transfer
                         and evidence["policy"]==self.policy
                         and evidence["signed_delivery_sha256"]==journal.digest(self.signed_delivery),
                         "original dispatch evidence differs")
            fence={"schema":SCHEMA,"original_evidence_sha256":journal.digest(evidence),
                   "request_id":self.transfer["request_id"],"delivery_id":self.transfer["delivery_id"]}
            guard=lambda:self.owner._guard(directory,lock,marker)
            journal.need(receiver._read(directory,NAME) is None and
                         receiver._read(directory,"archive-original-dispatch.json") is None
                         and receiver._read(directory,".archive-original-dispatch.json.terminal-pending") is None
                         and receiver._read(directory,"."+NAME+".terminal-pending") is None,
                         "original dispatch already recorded")
            publish_exact(directory,"archive-original-dispatch.json",None,fence,guard)
        finally:self.owner._close(directory,lock,marker)
        self.dispatched=True
        self._verify_socket()
        return ipc.send_synthetic_fd_once(self.sock,fd=fd,transfer=self.transfer,
                    policy=self.policy,handoff_state=self.owner.inspect_handoff())

    def retain(self, *, now):
        journal.need(self.dispatched and not self.used,"no original dispatch channel")
        self.used=True
        self._verify_socket()
        # Receive one bounded canonical receipt only, never ancillary FDs.
        # A bounded timeout is required on the selected original socket.
        timeout=self.sock.gettimeout()
        journal.need(type(timeout) in (int,float) and 0<timeout<=120,
                     "bounded original receipt channel required")
        fds=[]
        try:
            data,anc,flags,_=self.sock.recvmsg(receiver.MAX_LEDGER+1,
                socket.CMSG_SPACE(16*array.array("i").itemsize),socket.MSG_CMSG_CLOEXEC)
            for level,kind,body in anc:
                if level==socket.SOL_SOCKET and kind==socket.SCM_RIGHTS:
                    ints=array.array("i")
                    ints.frombytes(body[:len(body)//ints.itemsize*ints.itemsize])
                    fds.extend(ints)
            journal.need(not anc and not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC)
                         and 0<len(data)<=receiver.MAX_LEDGER,"invalid original publication frame")
            frame=json.loads(data,object_pairs_hook=receiver._unique)
            journal.exact(frame,"schema receipt")
            journal.need(frame["schema"]==FRAME_SCHEMA and ipc._canonical(frame)==data,
                         "invalid canonical publication frame")
            receipt=frame["receipt"]
            cd.validate_receipt(receipt,self.request,self.signed_delivery["delivery"],now=now)
            self._verify_socket()
            directory,lock,marker=self.owner._open()
            try:
                state=receiver._load(directory,sync=True)
                evidence=journal.original(state)
                fence=receiver._read(directory,"archive-original-dispatch.json",sync=True)
                journal.need(state["phase"]=="installing" and not state["revoked"]
                             and evidence["transfer"]==self.transfer
                             and evidence["signed_delivery_sha256"]==journal.digest(self.signed_delivery)
                             and fence=={"schema":SCHEMA,"original_evidence_sha256":journal.digest(evidence),
                                 "request_id":self.transfer["request_id"],"delivery_id":self.transfer["delivery_id"]},
                             "original publication owner evidence differs")
                pin={"schema":SCHEMA,"original_evidence_sha256":journal.digest(evidence),
                     "request_id":receipt["request_id"],"delivery_id":receipt["delivery_id"],
                     "receipt_id":receipt["receipt_id"],
                     "receipt_sha256":hashlib.sha256(ipc._canonical(receipt)).hexdigest()}
                guard=lambda:self.owner._guard(directory,lock,marker)
                journal.need(receiver._read(directory,NAME) is None and
                             receiver._read(directory,"."+NAME+".terminal-pending") is None,
                             "original receipt pin already recorded or uncertain")
                publish_exact(directory,NAME,None,pin,guard)
                return pin
            finally:self.owner._close(directory,lock,marker)
        finally:
            for fd in fds:os.close(fd)


def verify_retained(directory,evidence,expected_sha256,receipt_sha256):
    """Called inside the held owner/app scope; never writes or creates a pin."""
    journal.sha(expected_sha256)
    pin=receiver._read(directory,NAME,sync=True)
    journal.exact(pin,"schema original_evidence_sha256 request_id delivery_id receipt_id receipt_sha256")
    journal.need(pin["schema"]==SCHEMA and journal.digest(pin)==expected_sha256
                 and pin["original_evidence_sha256"]==journal.digest(evidence)
                 and pin["request_id"]==evidence["transfer"]["request_id"]
                 and pin["delivery_id"]==evidence["transfer"]["delivery_id"]
                 and pin["receipt_sha256"]==receipt_sha256,
                 "original owner receipt pin differs")
    return pin
