#!/usr/bin/env python3
"""#47 disposable credential-v1 process launcher. NEVER a production command.

Run in a new private loopback-only network namespace on a disposable machine,
using independently selected noneditable installed wheels. This test deliberately
simulates local owner/managed admission and a vault. It does not approve them.
No caller-supplied identity, URL, database, token, project or approval is accepted.
"""
import argparse
from contextlib import contextmanager, nullcontext
import fcntl
import base64
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import traceback
import time
import uuid

TERMINAL_CASES = ("receipt-before-commit", "receipt-after-commit",
                  "cancel-before-commit", "cancel-after-commit")
WRITE_CASES = ("pending-intent-only", "installed-intent-only", "installed-ledger-visible",
               "torn-operation", "foreign-operation", "torn-ledger", "foreign-ledger")
AUTHORITY_CASES = ("cancel-expired-message-before-commit", "cancel-expired-message-after-commit",
                   "cancel-expired-authority-after-commit", "cancel-revoked-after-commit")
CASES = TERMINAL_CASES + WRITE_CASES + AUTHORITY_CASES
UID = GID = 65534
TOKEN = b"SYNTHETIC_TEST_ONLY_" + b"A"*32
PREFIX = "zog-credential-v1-test-"
PATH = "/.well-known/zog/credential-delivery/v1"
ROUTES = (PATH, PATH+"/receipt", PATH+"/cancel")
PIN = {
    "zog/station_access/credential_v1_https_ingress.py":("station-access","32d57b5d938dac1f7fd86c506484088a0b03c2ca"),
    "zog/station_access/host_registry/credential_v1_broker.py":("station-access","7006913ef91a6be7dd35c0e3f11030b7c45f4a4b"),
    "zog/station_access/host_registry/credential_v1_authority.py":("station-access","13d29847719bc5ef528145a2fb6ed4e1dc7c602e"),
    "zog/station_access/host_registry/credential_v1_state.py":("station-access","9dbacfd4e3052fae13fc2674edda36d5049755fc"),
    "zog/host_install/issuer_cross_host_adoption.py":("host-install","7b3124909fd37df4ea724f0beb8f1c689c864614"),
    "zog/root_control/issuer_credentials.py":("root-control","c874b1112e1c0673fce2a6bdbab65d6d3d122751"),
    "zog/root_control/issuer_https_receiver.py":("root-control","d68af4e4b1f182f1c2eef6fc2dce785f8a0d7e98"),
    "zog/root_control/issuer_receipt_common.py":("root-control","4c1fe6b37c95d3cd038aba0c8a0df3b71a55d13f"),
    "zog/host_identify/credential_delivery.py":("host-identify","02332127defe565e00e398b71ada50d5c2bdd4d6"),
    "zog/host_deploy/certificate_cross_host_admission.py":("host-deploy","592983a3d299aaf1228248157fdea3908680f097"),
    "zog/host_deploy/certificate_cloudflare_canonical.py":("host-deploy","62084be726e3678184e2319cbe75acc1d482877e"),
    "zog/host_deploy/certificate_cloudflare_https_consumer.py":("host-deploy","607372e25c860e18f8581e2dde2291dc2d074850"),
}

def need(ok, why):
    if not ok:
        raise RuntimeError(why)

def check_network():
    need(sys.flags.isolated and sys.dont_write_bytecode,"use python -I -B")
    if os.geteuid()==0:
        need(os.readlink("/proc/self/ns/net")!=os.readlink("/proc/1/ns/net"),
             "fresh private network namespace required")
    # /sys may reflect the original namespace. /proc/net/dev is per-netns.
    lines=Path("/proc/net/dev").read_text().splitlines()[2:]
    need([s.split(":")[0].strip() for s in lines]==["lo"],"external interface present")

def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()

def save(path, value, mode=0o600):
    data=value if type(value) is bytes else canonical(value)
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,"wb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())
    path.chmod(mode)

def replace(path,value):
    temp=path.with_name("."+path.name+"-"+uuid.uuid4().hex)
    save(temp,value,stat.S_IMODE(path.stat().st_mode))
    os.replace(temp,path)
    fd=os.open(path.parent,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)

def load(path):
    return json.loads(path.read_bytes())

def count(path):
    return int(path.read_text()) if path.exists() else 0

def bump(path):
    if path.exists():replace(path,str(count(path)+1).encode())
    else:save(path,b"1")

def secure_parent(path):
    for p in (path,*path.parents):
        s=p.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022,
             "unprotected directory ancestry: "+str(p))

def check_installed():
    # Read selected component bytes BEFORE importing their code. This is
    # intentionally not a full dependency or native runtime attestation.
    import importlib.metadata as md
    for relative,(name,blob) in PIN.items():
        d=md.distribution(name)
        entry=[r for r in d.files or () if str(r)==relative]
        need(len(entry)==1 and entry[0].hash is not None,"missing pinned installed RECORD")
        p=Path(d.locate_file(entry[0]))
        secure_parent(p.parent)
        s=p.lstat()
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_nlink==1
             and not s.st_mode&0o022,"unprotected selected module")
        raw=p.read_bytes()
        need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,
             "wrong selected source blob")
        need(entry[0].hash.mode=="sha256" and
             entry[0].hash.value==base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
             and entry[0].size==len(raw),"wrong installed RECORD bytes")

def key(path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    return load_pem_private_key(path.read_bytes(),password=None)

def private_bytes(k):
    from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
    return k.private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption())

def tls(root, validity_hours):
    from datetime import datetime,timedelta,timezone
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes,serialization
    now=datetime.now(timezone.utc)
    ca=ec.generate_private_key(ec.SECP256R1())
    server=ec.generate_private_key(ec.SECP256R1())
    def name(n):return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,n)])
    issuer=name("disposable credential v1 CA")
    def cert(subject, signer, public, is_ca):
        b=(x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
           .public_key(public).serial_number(x509.random_serial_number())
           .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(hours=validity_hours+1))
           .add_extension(x509.BasicConstraints(ca=is_ca,path_length=0 if is_ca else None),critical=True))
        if not is_ca:
            b=b.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),critical=False)
        return b.sign(signer,hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
    save(root/"receiver/ca.pem",cert(issuer,ca,ca.public_key(),True),0o444)
    save(root/"ingress/cert.pem",cert(name("loopback"),ca,server.public_key(),False),0o444)
    p=root/"ingress/key.pem"
    save(p,private_bytes(server))
    os.chown(p,UID,GID)

def prepare(root,port,case,validity_hours=1):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from zog.host_identify import credential_delivery as cd, signatures
    from zog.root_control import issuer_credentials as credentials
    for n in ("station","receiver","ingress","socket"):
        (root/n).mkdir(mode=0o700)
    for n in ("ingress","socket"):
        os.chown(root/n,0,GID);(root/n).chmod(0o750)
    tls(root,validity_hours)
    host,authority=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
    now=int(time.time())
    guid=lambda:str(uuid.uuid4())
    origin="https://127.0.0.1:"+str(port)
    a={"schema":cd.AUTHORIZATION_SCHEMA,"issuer":origin,"host_id":guid(),
       "host_fingerprint":signatures.fingerprint(host.public_key()),"installation_id":guid(),
       "state_volume_id":guid(),"registry_id":"primary","consumer":"certify-manage",
       "purpose":"issuer-cloudflare-dns01","credential_id":"cloudflare-test-"+uuid.uuid4().hex,
       "credential_revision":4,"authorization_id":guid(),"revision":2,"status":"approved",
       "approved_at":now-10,"revoked_at":None,"expires_at":now+validity_hours*3600}
    # Signed canonical authorization is separately retained on both sides.
    envelope=cd.sign_authorization(a,authority)
    save(root/"station/authority-key.pem",private_bytes(authority))
    save(root/"station/host-public.json",{"public":signatures.public_text(host.public_key())})
    save(root/"station/authorization.json",envelope)
    save(root/"station/original.json",a)
    save(root/"receiver/host-key.pem",private_bytes(host))
    save(root/"receiver/authority-public.json",{"public":signatures.public_text(authority.public_key())})
    save(root/"receiver/authorization.json",envelope)
    save(root/"receiver/original.json",a)
    project=root/"receiver/project"
    parent=project/"state/mounts/persistent"/("2"*32)/"certificate-data"
    parent.mkdir(parents=True,mode=0o700)
    os.chown(parent,UID,GID)
    for n in ("runtime","application-request","application-request-result"):
        (project/"state"/n).mkdir(mode=0o700)
    records=root/"receiver/records"
    records.mkdir(mode=0o700);(records/"https-receipts").mkdir(mode=0o700)
    local={"schema":credentials.SCHEMA,"state":"approved","project":str(project),
           "certificate_id":"station-web","assignment_id":guid(),"assignment_revision":3,
           "credential_id":guid(),"credential_revision":4,"zone_id":"synthetic_zone",
           "zone_name":"example.test","grant_id":"1"*32,"storage_id":"2"*32,
           "policy_sha256":"3"*64,"receipt_sha256":"4"*64,"expires_at":now+validity_hours*3600}
    save(root/"receiver/local-approval.json",local)
    save(root/"station/local-id.json",{"id":credentials._authorization_id(local)})
    # Fixed scenario control, contains no credentials.
    save(root/"station/fault.json",{"terminal":case.split("-before")[0].split("-after")[0],
                                  "before":case.endswith("before-commit")})
    save(root/"ingress/fault.json",{"drop_delivery":case.startswith("cancel"),
        "drop_terminal":case.endswith("after-commit")},0o444)
    save(root/"ingress/origin.json",{"origin":origin},0o444)
    return a

def django(root):
    # Clean process environment and a fresh, isolated SQLite database.
    os.environ["DJANGO_SETTINGS_MODULE"]="zog.station_access.project.settings"
    os.environ["STATION_ACCESS_STATE_DIRECTORY"]=str(root/"station")
    import django
    django.setup()
    from django.conf import settings
    need(Path(settings.DATABASES["default"]["NAME"]).parent==root/"station",
         "foreign database")
    need(settings.HOST_CREDENTIAL_V1_BROKER_ENABLED is False
         and settings.HOST_CREDENTIAL_V1_LIVE_ENABLED is False,"shipped gates changed")

def protocol_clock(root, role):
    # Advance only the selected canonical protocol clock, not OS/TLS or HTTP
    # signature time. This simulates elapsed body/authority lifetime explicitly.
    from types import SimpleNamespace
    from zog.host_identify import credential_delivery as cd
    marker = root / role / "protocol-clock.json"
    if marker.exists():
        moment = load(marker)["now"]
        cd.time = SimpleNamespace(time=lambda: moment)
        return moment
    return None

def broker(root):
    need(os.geteuid()==0,"broker must run as root")
    django(root)
    from django.core.management import call_command
    from django.conf import settings
    from zog.station_access.host_registry import credential_v1_authority as authority
    from zog.station_access.host_registry import credential_v1_broker as broker_module
    from zog.station_access.host_registry.models import SecurityGate
    from zog.host_identify import credential_delivery as cd,signatures
    station=root/"station"
    protocol_clock(root, "station")
    call_command("migrate",verbosity=0,interactive=False)
    SecurityGate.objects.get_or_create(pk=1)
    signer=key(station/"authority-key.pem")
    host=signatures.public_key(load(station/"host-public.json")["public"])
    original=load(station/"original.json")
    local_id=load(station/"local-id.json")["id"]
    settings.HOST_IDENTITY_ORIGIN=original["issuer"]
    settings.HOST_CREDENTIAL_HTTPS_INGRESS_UID=UID
    # Explicit synthetic only, in this child process. No durable flag edits.
    settings.HOST_CREDENTIAL_V1_BROKER_ENABLED=True
    settings.HOST_CREDENTIAL_V1_LIVE_ENABLED=True
    mode = load(station/"authority-test.json")["mode"] if (station/"authority-test.json").exists() else "normal"
    def selected(*,permit_revoked=False):
        envelope = station/"authorization.json"
        if mode == "stale":
            envelope = station/"prior-authorization.json"
        current=cd.verify_authorization(load(envelope),signer.public_key(),
                    expected_issuer=original["issuer"],expected_binding=cd.binding(original))
        need(current["status"]=="approved" or permit_revoked,"synthetic authority revoked")
        return {"authorization_id":local_id},current,signer
    def current(grant,auth):
        need(selected()[:2]==(grant,auth),"synthetic authority changed")
        return host
    def vault(identifier):
        need(identifier==local_id,"foreign synthetic vault selection")
        bump(station/"vault-count")
        return TOKEN
    authority._identity_and_authorization=selected
    authority._current=current
    authority.legacy._read_local_token=vault
    if mode == "revoked":
        # Exercise the actual root-only signed authority reconciliation.
        status, revision = authority.reconcile_reviewed_authorization()
        need((status, revision) == ("revoked", original["revision"]+1), "revocation not reconciled")
        save(station/"revocation-reconciled.json", {"status":status,"revision":revision})
    real_handle=authority.handle
    real_save=authority.store._save
    def save_fault(row,auth,state):
        result=real_save(row,auth,state)
        fault=load(station/"fault.json")
        terminal="installed" if fault["terminal"]=="receipt" else "cancelled-after-delivery"
        if fault["before"] and state["requests"] and state["requests"][-1]["status"]==terminal:
            raise OSError("test-only rollback after ledger save")
        return result
    authority.store._save=save_fault
    def handle(route,headers,body):
        bump(station/"post-count")
        # Persist only validated public nonce for evidence, not request body.
        value=json.loads(body)
        nonce,_=signatures.verify(original["issuer"]+route,"POST",headers,body,host,value["host_id"])
        save(station/("nonce-"+str(count(station/"post-count"))),{"nonce":nonce,"route":route})
        # Nonsecret terminal evidence only; never persist delivery bodies.
        if route != PATH:
            save(station/("terminal-"+str(count(station/"post-count"))),value)
        try:
            status,data=real_handle(route,headers,body)
        except Exception as exc:
            # Record only an allowlisted refusal code in this synthetic fixture.
            code=str(exc)
            allowed={"invalid-cancel-lifetime","invalid-authorization-lifetime",
                     "synthetic authority revoked","authorization-rollback"}
            if code in allowed:
                save(station/("denied-"+str(count(station/"post-count"))),{"code":code})
            raise
        if status==200:bump(station/"delivery-count")
        return status,data
    authority.handle=handle
    path=root/"socket/broker.sock"
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
        listener.bind(str(path));os.chown(path,0,GID);path.chmod(0o660)
        listener.listen(4);broker_module.check_listener(listener,str(path))
        save(station/"broker-ready",{"pid":os.getpid()})
        while True:broker_module.serve_once(listener)

def ingress(root,fd):
    need(os.geteuid()==UID and os.getegid()==GID and not os.getgroups(),
         "ingress must be unprivileged")
    from http.server import BaseHTTPRequestHandler,HTTPServer
    from zog.station_access import credential_v1_https_ingress as app
    for protected in ("station/authority-key.pem","receiver/host-key.pem","station/authorization.json"):
        need(not os.access(root/protected,os.R_OK),"ingress has access to private role data")
    need(app.ENABLED not in os.environ,"ambient ingress activation")
    os.environ[app.ENABLED]="1"
    os.environ[app.SOCKET_PATH]=str(root/"socket/broker.sock")
    data=root/"ingress"
    class Handler(BaseHTTPRequestHandler):
        protocol_version="HTTP/1.0"
        def log_message(self,*_):pass
        def do_POST(self):
            try:
                need(self.path in ROUTES,"unselected route")
                need(not self.headers.get("Transfer-Encoding"),"unsupported framing")
                n=int(self.headers["Content-Length"])
                need(0<n<=app.MAX_BODY and len(self.headers.get_all("Content-Length"))==1,
                     "invalid frame")
                raw=self.rfile.read(n)
                need(len(raw)==n,"short frame")
                env={"REQUEST_METHOD":"POST","PATH_INFO":self.path,"QUERY_STRING":"",
                     "wsgi.url_scheme":"https","wsgi.input":io.BytesIO(raw),
                     "CONTENT_LENGTH":str(n),"CONTENT_TYPE":self.headers.get("Content-Type")}
                for h in app.HEADERS:
                    need(len(self.headers.get_all(h) or [])==1,"missing or duplicate signed header")
                    if h!="Content-Type":env["HTTP_"+h.upper().replace("-","_")]=self.headers[h]
                for h in ("Cookie","Authorization"):
                    if self.headers.get(h):env["HTTP_"+h.upper()]=self.headers[h]
                response=[]
                result=b"".join(app.application(env,lambda status,headers:response.append((status,headers))))
                status,headers=response[0]
                fault=load(data/"fault.json")
                if ((self.path==PATH and status.startswith("200") and fault["drop_delivery"])
                    or (self.path!=PATH and status.startswith("204") and fault["drop_terminal"])):
                    self.close_connection=True
                    return  # real successful broker result lost before HTTPS response
                self.send_response(int(status.split()[0]))
                for h,v in headers:self.send_header(h,v)
                self.end_headers();self.wfile.write(result)
            except Exception:
                self.close_connection=True
        def do_GET(self):
            self.send_error(403)
    server=HTTPServer(("127.0.0.1",0),Handler,bind_and_activate=False)
    server.socket.close()
    listener=socket.socket(fileno=fd)
    need(listener.getsockname()[0]=="127.0.0.1","foreign listener")
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(data/"cert.pem",data/"key.pem")
    server.socket=context.wrap_socket(listener,server_side=True)
    server.serve_forever(poll_interval=0.1)

def receiver(root,action):
    need(os.geteuid()==0,"receiver must be root")
    from zog.root_control import issuer_https_receiver as r
    from zog.root_control.issuer_receipt_common import CredentialReceiptDenied
    from zog.host_identify import credential_delivery as cd,signatures
    data=root/"receiver"
    moment=protocol_clock(root,"receiver")
    if moment is not None:
        from types import SimpleNamespace
        r.time=SimpleNamespace(time=lambda:moment)
    original=load(data/"original.json")
    local=load(data/"local-approval.json")
    project=r.Project(data/"project")
    need(project.path==data/"project" and r.LIVE_NETWORK_ACTIVATION is False,"wrong receiver fixture")
    host=key(data/"host-key.pem")
    ca=signatures.public_key(load(data/"authority-public.json")["public"])
    r.credentials.AUTH_ROOT=data/"records"
    local_id=r.credentials._authorization_id(local)
    profile={"schema":r.PROFILE_SCHEMA,"project":str(project.path),
             "https_origin":original["issuer"],"tls_authority_pin_sha256":"a"*64,
             "station_signer_pin_sha256":"b"*64,"credential_authority_pin_sha256":"c"*64,
             "owner_authority_sha256":"d"*64,
             **{k:original[k] for k in ("host_id","host_fingerprint","installation_id","state_volume_id",
                                        "registry_id","credential_revision")},
             "authorization_id":local_id,"assignment_id":local["assignment_id"],
             "assignment_revision":3,"receipt_sha256":local["receipt_sha256"],"purpose":r.PURPOSE,
             "delivery_credential_id":original["credential_id"],
             "credential_authorization_id":original["authorization_id"],
             "credential_authorization_revision":original["revision"],
             "grant_id":local["grant_id"],"storage_id":local["storage_id"],"consumer_uid":UID}
    # Synthetic owner admission only: no real grant or protected admission
    # is fabricated. Leave the shipped global activation flag unchanged.
    sentinel=object()
    def native(value):
        need(value is sentinel and r.LIVE_NETWORK_ACTIVATION is False,"not synthetic admission")
    r._native=native
    r._profile=lambda p:dict(profile) if p.path==project.path else r._deny()
    def local_approval(p,_path):
        need(p.path==project.path and load(data/"local-approval.json")==local,
             "synthetic local approval changed")
        return local,{"uid":UID,"gid":GID,"grant_id":local["grant_id"]}
    r.credentials._authorization=local_approval
    r.credentials._policy=lambda:({"challenge":"dns-01"},local["policy_sha256"])
    r._approval=lambda p,prof:(local_id,{"credential_id":local["credential_id"],
                            "policy_sha256":local["policy_sha256"]}) if p.path==project.path else r._deny()
    r._authority_key=lambda p:ca
    r._signed_authorization_path=lambda p:data/"authorization.json"
    r._TLS_CA=data/"ca.pem"
    actual=r.credentials.install_from_fd
    def install(p,fd,**kw):
        need(Path(p)==project.path and stat.S_ISFIFO(os.fstat(fd).st_mode),"not private pipe fixture")
        result=actual(p,fd,**kw)
        if result["replayed"] is False:bump(data/"install-count")
        return result
    r.credentials.install_from_fd=install
    opts={"private_identity":host,"admission":sentinel}
    if action.startswith("interrupt-"):
        # Real receiver writes through its own protected atomic helpers.
        # Exit the child without unwinding immediately after a completed
        # operation write or ledger write, before the next durable step.
        selected=action.removeprefix("interrupt-")
        write=r._write_record
        persist=r._persist_state
        def write_then_exit(p,record):
            result=write(p,record)
            if (selected=="pending" and record["phase"]=="pending" or
                selected=="installed-intent" and record["phase"]=="installed"):
                os._exit(73)
            return result
        def ledger_then_exit(p,state):
            result=persist(p,state)
            if selected=="installed-ledger" and state["requests"][-1]["status"]=="installed":
                os._exit(73)
            return result
        r._write_record=write_then_exit
        r._persist_state=ledger_then_exit
        action="receive"
    try:
        if action in ("probe-original-cancel", "probe-fresh-cancel"):
            # Independently sign the retained body without the client-side
            # cancellation validator, solely to exercise the actual sender's
            # rejection. The regular recovery path still uses prepare_cancel.
            op=r._operation(project)
            payload=op["ack_payload"]
            if action=="probe-fresh-cancel":
                now=int(time.time())
                payload=dict(payload,created_at=now,expires_at=now+60)
            prepared=signatures.sign(original["issuer"]+r.CANCEL_PATH,cd.canonical(payload),
                                     host,payload["host_id"])
            r._post(profile,prepared,expected_status=204)
            result={"status":"unexpected-acceptance"}
        elif action=="receive":result=r.receive_and_install(project.path,**opts)
        elif action=="cancel":result=r.cancel_pending(project.path,**opts)
        else:
            op=r._operation(project)
            result=r.recover_acknowledgement(project.path,request_id=op["request"]["request_id"],**opts)
        print(json.dumps({"status":result["status"],"pid":os.getpid()}))
    except CredentialReceiptDenied:
        print(json.dumps({"status":"hold","pid":os.getpid()}))

def snapshot(root):
    django(root)
    from zog.station_access.host_registry.models import HttpsCredentialV1Ledger,HttpsCredentialV1Operation,ReplayRecord
    from django.db import connections
    row=HttpsCredentialV1Ledger.objects.get()
    op=HttpsCredentialV1Operation.objects.get()
    stored=canonical([row.state,op.request,op.delivery_metadata])
    need(TOKEN not in stored and base64.b64encode(TOKEN) not in stored,"secret persisted in station")
    nonces=list(ReplayRecord.objects.values_list("nonce",flat=True))
    print(json.dumps({"state":row.state,"operation_count":HttpsCredentialV1Operation.objects.count(),
                      "operation_request_id":str(op.request_id),"request":op.request,
                      "delivery_metadata":op.delivery_metadata,"authorization_sha256":row.authorization_sha256,
                      "nonces":sorted(nonces),"pid":os.getpid()}))
    connections.close_all()

def station_evidence(snap):
    return {k:v for k,v in snap.items() if k!="pid"}

def agree_terminal(op, snap, original_delivery=None):
    """Correlate actual ORM operation and ledger, not just status strings."""
    row,=snap["state"]["requests"]
    local,=op["ledger"]["requests"]
    request=op["request"]
    need(snap["operation_count"]==1 and snap["operation_request_id"]==request["request_id"]
         and snap["request"]==request and row["request_id"]==local["request_id"]==request["request_id"],
         "station and receiver request differ")
    meta=snap["delivery_metadata"]
    need(meta["request_id"]==request["request_id"] and meta["delivery_id"]==row["delivery_id"],
         "station delivery identity differs")
    if original_delivery is not None:
        need(meta==original_delivery,"original station delivery metadata changed")
    for k in ("authorization_revision","credential_revision","action","previous_delivery_id"):
        need(row[k]==local[k]==request[k],"request revision or action differs")
    if op["phase"]=="installed":
        need(row["status"]==local["status"]=="installed"
             and meta=={k:op["delivery_metadata"][k] for k in meta}
             and row["delivery_id"]==local["delivery_id"]==op["ack_payload"]["delivery_id"]
             and row["receipt_id"]==local["receipt_id"]==op["ack_payload"]["receipt_id"]
             and row["cancel_id"] is None and local["cancel_id"] is None
             and snap["state"]["rotation_required"] is False and op["ledger"]["rotation_required"] is False,
             "installation identity or rotation differs")
    else:
        # The signed delivery response was lost: station knows its delivery
        # ID; the receiver has no authenticated delivery metadata to compare.
        need(row["status"]=="cancelled-after-delivery" and local["status"]=="cancelled"
             and row["cancel_id"]==local["cancel_id"]==op["ack_payload"]["cancel_id"]
             and row["receipt_id"] is None and local["receipt_id"] is None
             and local["delivery_id"] is None and not op["delivery_metadata"]
             and snap["state"]["rotation_required"] is True and op["ledger"]["rotation_required"] is True,
             "cancellation identity or conservative rotation differs")

def child_env():
    return {"PATH":"/usr/bin:/bin","HOME":"/nonexistent","LANG":"C.UTF-8"}


PERSISTENT_PARENT = Path("/var/lib/zog-cv1-fixtures")

def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()

def retained_inventory(root, *, sync=False):
    """Private checkpoint of actual retained fixture bytes and inodes."""
    result={}
    for path in sorted(root.rglob("*")):
        rel=path.relative_to(root).as_posix()
        if rel in ("network.json","checkpoint.json","resume-intent.json","completed.json"):
            continue
        if (rel.startswith("child-") and rel.endswith(".log")) or (rel.startswith("station/") and
                (".sqlite" in path.name or path.name.endswith(("-wal","-shm")))):
            # Logs are separately checked for synthetic secret leakage.
            raw=path.read_bytes()
            need(TOKEN not in raw and base64.b64encode(TOKEN) not in raw,"secret in database or child log")
        st=path.lstat()
        need(stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode),"foreign retained fixture object")
        row={"dev":st.st_dev,"ino":st.st_ino,"uid":st.st_uid,"gid":st.st_gid,"mode":stat.S_IMODE(st.st_mode)}
        if stat.S_ISREG(st.st_mode):
            need(st.st_nlink==1,"aliased retained fixture file")
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:
                opened=os.fstat(fd)
                need((opened.st_dev,opened.st_ino)==(st.st_dev,st.st_ino),"changed retained file")
                with os.fdopen(os.dup(fd),"rb") as stream:row["sha256"]=hashlib.file_digest(stream,"sha256").hexdigest()
                if sync:os.fsync(fd)
            finally:os.close(fd)
        result[rel]=row
    if sync:
        for path in sorted((p for p in root.rglob("*") if p.is_dir()),key=lambda p:len(p.parts),reverse=True):
            fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
        sync_dir(root)
    return result

def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

@contextmanager
def persistent_root(fixture_id, resume):
    need(uuid.UUID(fixture_id).hex==fixture_id,"fixture ID must be a canonical UUID hex")
    secure_parent(PERSISTENT_PARENT.parent)
    if not PERSISTENT_PARENT.exists():
        need(not resume,"missing retained fixture parent")
        PERSISTENT_PARENT.mkdir(mode=0o700)
        # The ingress must traverse to its own private test role only.
        PERSISTENT_PARENT.chmod(0o711);sync_dir(PERSISTENT_PARENT.parent)
    secure_parent(PERSISTENT_PARENT)
    root=PERSISTENT_PARENT/(PREFIX+fixture_id)
    lock=PERSISTENT_PARENT/(fixture_id+".lock")
    fd=os.open(lock,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC|
               (0 if resume else os.O_CREAT|os.O_EXCL),0o600)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1
             and stat.S_IMODE(st.st_mode)==0o600,"foreign fixture lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if not resume:
            root.mkdir(mode=0o711);root.chmod(0o711);sync_dir(PERSISTENT_PARENT)
        secure_parent(root)
        yield root
    finally:os.close(fd)

def fixture_identity(root):
    lock=PERSISTENT_PARENT/(root.name.removeprefix(PREFIX)+".lock")
    def row(p):
        st=p.lstat()
        return {"dev":st.st_dev,"ino":st.st_ino,"uid":st.st_uid,"gid":st.st_gid,"mode":stat.S_IMODE(st.st_mode)}
    return {"root":row(root),"lock":row(lock),"parent":row(root.parent)}

def retained_validity(root, *, now=None):
    """Report original deadlines; never refresh a checkpoint or its files."""
    from cryptography import x509
    moment=int(time.time()) if now is None else now
    original=load(root/"receiver/original.json")
    local=load(root/"receiver/local-approval.json")
    deadline=original["expires_at"]
    need(type(deadline) is int and local["expires_at"]==deadline,
         "retained authority and local approval deadlines differ")
    ca=x509.load_pem_x509_certificate((root/"receiver/ca.pem").read_bytes())
    server=x509.load_pem_x509_certificate((root/"ingress/cert.pem").read_bytes())
    tls_deadline=min(int(c.not_valid_after_utc.timestamp()) for c in (ca,server))
    need(moment<deadline and moment<tls_deadline,"retained fixture validity expired; HOLD")
    return {"authority_expires_at":deadline,"local_approval_expires_at":deadline,
            "tls_expires_at":tls_deadline}


def fixture_validity(case,fixture_id,resume_sha,hours):
    if resume_sha:
        need(hours is None,"cannot change retained fixture validity")
        return 1
    if fixture_id:
        need(case in TERMINAL_CASES and type(hours) is int and 2<=hours<=72,
             "fresh persistent fixture requires explicit --fixture-validity-hours (2..72)")
        return hours
    need(hours is None,"validity override is only for fresh persistent fixtures")
    return 1


def checkpoint(root, case, op, before, first_nonce):
    # Broker and ingress have stopped; socket and ready marker removed.
    deadlines=retained_validity(root)
    value={"schema":"zog-credential-v1-persistent-fixture-v1","case":case,
           "boot_id":boot_id(),"identity":fixture_identity(root),"operation_sha256":hashlib.sha256(canonical(op)).hexdigest(),
           "original_request_id":op["request"]["request_id"],"first_nonce":first_nonce,
           "original_station_status":before["state"]["requests"][0]["status"],
           "inventory":retained_inventory(root,sync=True)}
    save(root/"checkpoint.json",value)
    sync_dir(root)
    return {"status":"CHECKPOINTED_DISPOSABLE_ONLY","case":case,
            "fixture_id":root.name.removeprefix(PREFIX),"boot_id":value["boot_id"],
            "request_id":value["original_request_id"],
            "checkpoint_sha256":hashlib.sha256((root/"checkpoint.json").read_bytes()).hexdigest(),
            **deadlines,"production_activation_authorized":False}

def reopen_checkpoint(root, case, expected_sha, require_reboot):
    need(not (root/"resume-intent.json").exists() and not (root/"completed.json").exists(),
         "already resumed or uncertain resumed operation; HOLD")
    marker=root/"checkpoint.json"
    st=marker.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600,"unprotected checkpoint")
    raw=marker.read_bytes()
    need(hashlib.sha256(raw).hexdigest()==expected_sha,"checkpoint digest differs")
    value=json.loads(raw)
    need(value["schema"]=="zog-credential-v1-persistent-fixture-v1" and value["case"]==case,
         "foreign checkpoint")
    need(not require_reboot or boot_id()!=value["boot_id"],"actual reboot required")
    need(fixture_identity(root)==value["identity"],"retained root/lock identity differs")
    need(retained_inventory(root)==value["inventory"],"retained fixture identity or bytes differ")
    need((root/"launcher.py").read_bytes()==Path(__file__).read_bytes(),"selected launcher changed")
    retained_validity(root)
    save(root/"resume-intent.json",{"checkpoint_sha256":expected_sha,"boot_id":boot_id()})
    sync_dir(root)
    return value

def run_case(case, fixture_id=None, resume_sha=None, require_reboot=False, validity_hours=None):
    hours=fixture_validity(case,fixture_id,resume_sha,validity_hours)
    check_installed()
    selected=(persistent_root(fixture_id,bool(resume_sha)) if fixture_id else
              tempfile.TemporaryDirectory(prefix=PREFIX,dir="/run"))
    with selected as name:
        root=Path(name)
        if not resume_sha:root.chmod(0o711)
        script=root/"launcher.py"
        retained=None
        if resume_sha:
            retained=reopen_checkpoint(root,case,resume_sha,require_reboot)
            replace(root/"network.json",{"net":os.readlink("/proc/self/ns/net")})
        else:
            save(root/"network.json",{"net":os.readlink("/proc/self/ns/net")},0o444)
            save(script,Path(__file__).read_bytes(),0o444)
        listener=socket.socket()
        original=load(root/"receiver/original.json") if retained else None
        port=int(original["issuer"].rsplit(":",1)[1]) if retained else 0
        listener.bind(("127.0.0.1",port));listener.listen(8)
        if original is None:original=prepare(root,listener.getsockname()[1],case,hours)
        children=[]
        def command(role,*args):
            return [sys.executable,"-I","-B",str(script),"--child",role,str(root),*args]
        def start(role,*args,**kw):
            log=root/("child-"+role+"-"+uuid.uuid4().hex+".log")
            with log.open("xb") as stream:
                proc=subprocess.Popen(command(role,*args),env=child_env(),cwd=root,
                        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=stream,**kw)
            children.append(proc);return proc
        def stop(proc):
            if proc.poll() is None:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
        def call(role,*args):
            cp=subprocess.run(command(role,*args),env=child_env(),cwd=root,
                              stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
            if cp.returncode:
                for line in cp.stderr.decode("ascii",errors="replace").splitlines():
                    if line.startswith("TEST_CHILD_FAILURE "):print(line,file=sys.stderr)
                need(False,role+" child failed")
            return json.loads(cp.stdout)
        def crash(action):
            cp=subprocess.run(command("receiver",action),env=child_env(),cwd=root,
                              stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
            need(cp.returncode==73,"receiver did not exit at selected durable boundary")
        def start_broker():
            ready=root/"station/broker-ready";sock=root/"socket/broker.sock"
            need(not ready.exists() and not sock.exists(),"unexpected broker state")
            p=start("broker")
            end=time.monotonic()+45
            while not ready.exists():
                need(p.poll() is None and time.monotonic()<end,"broker startup failed")
                time.sleep(0.05)
            need(load(ready)["pid"]==p.pid,"foreign broker")
            return p
        def start_ingress():
            p=start("ingress",str(listener.fileno()),pass_fds=(listener.fileno(),),
                    user=UID,group=GID,extra_groups=[])
            # Real TLS handshake readiness, no credential request.
            ctx=ssl.create_default_context(cafile=str(root/"receiver/ca.pem"))
            end=time.monotonic()+10
            while True:
                try:
                    with socket.create_connection(listener.getsockname(),timeout=0.5) as client:
                        with ctx.wrap_socket(client,server_hostname="127.0.0.1"):pass
                    return p
                except (OSError,ssl.SSLError):
                    need(p.poll() is None and time.monotonic()<end,"ingress startup failed")
        def operation():
            paths=list((root/"receiver/records/https-receipts").glob("*.operation.json"))
            need(len(paths)==1,"missing exact receiver operation")
            return load(paths[0])
        try:
            if not retained:
                b=start_broker();i=start_ingress()
                # A valid signed delivery request from the wrong Unix UID
                # must never reach the real authority handler or reserve a row.
                from zog.host_identify import credential_delivery as cd
                from zog.root_control import issuer_https_receiver as r
                from zog.station_access import credential_v1_https_ingress as app
                probe=r._new_request(original,cd.new_ledger(original))
                signed=cd.prepare_request(original["issuer"]+PATH,probe,original,
                                          key(root/"receiver/host-key.pem"))
                frame=app._frame(PATH,signed.body,
                                 {h:signed.headers[h] for h in app.HEADERS})
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as other:
                    other.settimeout(5)
                    other.connect(str(root/"socket/broker.sock"))
                    try:
                        other.sendall(frame)
                        other.shutdown(socket.SHUT_WR)
                        need(other.recv(1)==b"","root peer incorrectly admitted")
                    except (BrokenPipeError,ConnectionResetError):
                        pass  # broker may close before reading the forbidden frame
                need(count(root/"station/post-count")==count(root/"station/vault-count")==0,
                     "wrong UID reached authority handler")
                if case in WRITE_CASES:
                    pending=case=="pending-intent-only"
                    fault=("pending" if pending else "installed-ledger" if case=="installed-ledger-visible" else "installed-intent")
                    crash("interrupt-"+fault)
                    directory=root/"receiver/records/https-receipts"
                    operation_path,=directory.glob("*.operation.json")
                    ledger_path=directory/operation_path.name.replace(".operation.json",".credential-ledger.json")
                    op=load(operation_path)
                    need(op["phase"]==("pending" if pending else "installed") and not op["acknowledged"],
                         "unexpected interrupted operation")
                    need(count(root/"station/post-count")==int(not pending) and
                         count(root/"station/vault-count")==int(not pending) and
                         count(root/"station/delivery-count")==int(not pending) and
                         count(root/"receiver/install-count")==int(not pending),"unexpected pre-recovery effects")
                    if pending:need(not ledger_path.exists(),"pending intent was not the only record")
                    elif case=="installed-ledger-visible":need(load(ledger_path)==op["ledger"],"terminal ledger not visible")
                    else:need(load(ledger_path)!=op["ledger"],"terminal write-ahead boundary not interrupted")
                    stop(i);stop(b)
                    (root/"socket/broker.sock").unlink();(root/"station/broker-ready").unlink()
                    invalid=case.startswith(("torn-","foreign-"))
                    if invalid:
                        damaged=operation_path if case.endswith("operation") else ledger_path
                        if case.startswith("torn-"):
                            replace(damaged,b'{"schema":')
                        elif damaged==operation_path:
                            foreign=load(damaged);foreign["profile_sha256"]="f"*64;replace(damaged,foreign)
                        else:
                            foreign=load(damaged);foreign["host_id"]=str(uuid.uuid4());replace(damaged,foreign)
                    observed={p.name:p.read_bytes() for p in directory.iterdir() if p.is_file()}
                    b2=start_broker();i2=start_ingress()
                    recovery=call("receiver","recover")
                    posts=count(root/"station/post-count")
                    if pending or invalid:
                        need(recovery["status"]=="hold" and call("receiver","receive")["status"]=="hold",
                             "uncertain or foreign record admitted")
                        need(count(root/"station/post-count")==posts==int(not pending),"unexpected retransmission")
                        need(count(root/"station/vault-count")==count(root/"station/delivery-count")==int(not pending)
                             and count(root/"receiver/install-count")==int(not pending),"unexpected repeated effect")
                        if pending:
                            need(load(ledger_path)==op["ledger"] and operation_path.read_bytes()==observed[operation_path.name]
                                 and load(ledger_path)["rotation_required"],"pending-only intent not reconciled exactly")
                        else:
                            need({p.name:p.read_bytes() for p in directory.iterdir() if p.is_file()}==observed,
                                 "damaged or foreign records modified")
                    else:
                        final=operation()
                        need(recovery["status"]=="installed" and final["acknowledged"] and
                             final["ack_payload"]==op["ack_payload"] and final["request"]==op["request"] and
                             final["delivery_metadata"]==op["delivery_metadata"] and load(ledger_path)==op["ledger"],
                             "terminal write-ahead recovery differs")
                        snap=call("snapshot")
                        need(snap["operation_count"]==1 and snap["state"]["requests"][0]["status"]=="installed",
                             "station terminal state differs")
                        agree_terminal(final,snap)
                        need(posts==2 and call("receiver","recover")["status"]=="installed" and
                             count(root/"station/post-count")==posts,"terminal replay caused extra POST")
                        need(count(root/"station/vault-count")==count(root/"station/delivery-count")==
                             count(root/"receiver/install-count")==1,"repeated terminal effect")
                    stop(i2);stop(b2)
                    (root/"socket/broker.sock").unlink();(root/"station/broker-ready").unlink()
                    retained_inventory(root)
                    return {"case":case,"status":"PASS_DISPOSABLE_WRITE_RECOVERY_ONLY","request_id":op["request"]["request_id"],
                            "original_terminal_id":(op["ack_payload"] or {}).get("receipt_id"),
                            "outcome":"hold" if pending or invalid else "installed","pending_intent_reconciled":pending,
                            "foreign_or_torn_refused":invalid,"posts":posts,"installs":int(not pending),
                            "vault_reads":int(not pending),"delivery_emissions":int(not pending),
                            "reboot":"NOT_RUN","native_admission":"SIMULATED","production_activation_authorized":False}
                first=call("receiver","receive")
                need(first["status"]=="hold","fault did not interrupt receiver")
                if case.startswith("cancel"):
                    need(operation()["phase"]=="pending","lost delivery not uncertain")
                    terminal=call("receiver","cancel")
                    need(terminal["status"]=="hold","cancellation fault not exercised")
                else:terminal=first
                op=operation()
                expect="cancelled" if case.startswith("cancel") else "installed"
                need(op["phase"]==expect and not op["acknowledged"],"wrong retained terminal")
                before=call("snapshot")
                first_nonce=load(root/"station/nonce-2")["nonce"]
                need((first_nonce in before["nonces"])==case.endswith("after-commit"),
                     "nonce durability does not match injected fault")
                want="cancelled-after-delivery" if expect=="cancelled" else "installed"
                need(before["state"]["requests"][0]["status"]==(want if case.endswith("after-commit") else "delivered"),
                     "station commit boundary differs")
                # Restart all roles without deleting DB, WAL, operation or ledger.
                stop(i);stop(b)
                (root/"socket/broker.sock").unlink();(root/"station/broker-ready").unlink()
                if fixture_id:
                    return checkpoint(root,case,op,before,first_nonce)
            else:
                op=operation()
                expect="cancelled" if case.startswith("cancel") else "installed"
                want="cancelled-after-delivery" if expect=="cancelled" else "installed"
                need(op["phase"]==expect and not op["acknowledged"] and
                     hashlib.sha256(canonical(op)).hexdigest()==retained["operation_sha256"] and
                     op["request"]["request_id"]==retained["original_request_id"],
                     "retained terminal differs")
                first_nonce=retained["first_nonce"]
            if case in AUTHORITY_CASES:
                # Fresh ephemeral fixtures only. Never edit persistent
                # checkpoint contents or change the signed original expiry.
                need(not retained and not fixture_id,"authority tests must be ephemeral")
                replace(root/"station/fault.json",{"terminal":"receipt","before":False})
                replace(root/"ingress/fault.json",{"drop_delivery":False,"drop_terminal":False})
                original_cancel=op["ack_payload"]
                initial=station_evidence(before)
                original_delivery=before["delivery_metadata"]
                old_nonce=first_nonce
                expired_message="expired-message" in case
                expired_authority="expired-authority" in case
                if expired_message or expired_authority:
                    moment=(original_cancel["expires_at"] if expired_message else original["expires_at"])+120
                    save(root/"station/protocol-clock.json",{"now":moment})
                    if expired_message:
                        need(moment<original["expires_at"],"authority must still be current")
                        save(root/"receiver/protocol-clock.json",{"now":moment})
                else:
                    # Station retains a higher signed revocation; receiver
                    # retains its original independently signed approval.
                    p=root/"station/authorization.json"
                    save(root/"station/prior-authorization.json",p.read_bytes())
                    revoked=dict(original,status="revoked",revision=original["revision"]+1,
                                 revoked_at=int(time.time()))
                    replace(p,cd.sign_authorization(revoked,key(root/"station/authority-key.pem")))
                    save(root/"station/authority-test.json",{"mode":"revoked"})
                b2=start_broker();i2=start_ingress()
                if expired_message:
                    need(call("receiver","probe-original-cancel")["status"]=="hold","expired original accepted")
                    need(load(root/"station/denied-3")["code"]=="invalid-cancel-lifetime",
                         "not original cancellation expiry refusal")
                    need(station_evidence(call("snapshot"))==initial,"expired body modified durable sender")
                    need(call("receiver","recover")["status"]=="cancelled","renewed cancel failed")
                    final=operation(); snap=call("snapshot")
                    need(final["acknowledged"] and final["ack_payload"]==original_cancel and
                         final["send_payload"]==dict(original_cancel,created_at=moment,expires_at=moment+60),
                         "renewal changed more than validity")
                    need(load(root/"station/terminal-3")==original_cancel and
                         load(root/"station/terminal-4")==final["send_payload"],"wire cancellation differs")
                    n3=load(root/"station/nonce-3")["nonce"];n4=load(root/"station/nonce-4")["nonce"]
                    need(len({old_nonce,n3,n4})==3 and n3 not in snap["nonces"] and n4 in snap["nonces"],
                         "expiry nonce outcome differs")
                    agree_terminal(final,snap,original_delivery)
                    need(call("receiver","recover")["status"]=="cancelled" and
                         count(root/"station/post-count")==4,"renewal repeated POST")
                    outcome="renewed"
                elif expired_authority:
                    # The original body may still be current in real time,
                    # but the station's protocol authority clock is expired.
                    need(call("receiver","recover")["status"]=="hold","expired station authority admitted")
                    need(load(root/"station/denied-3")["code"]=="invalid-authorization-lifetime",
                         "not signed authority expiry refusal")
                    need(station_evidence(call("snapshot"))==initial,"expired authority mutated sender")
                    need(operation()==op,"expired station authority changed receiver")
                    save(root/"receiver/protocol-clock.json",{"now":moment})
                    need(call("receiver","recover")["status"]=="hold" and
                         count(root/"station/post-count")==3 and operation()==op,
                         "expired local authority reached sender or changed operation")
                    snap=call("snapshot"); final=operation()
                    agree_terminal(final,snap,original_delivery)
                    outcome="authority-expired-hold"
                else:
                    need(load(root/"station/revocation-reconciled.json")==
                         {"status":"revoked","revision":original["revision"]+1},"signed revocation not durable")
                    revoked_snap=call("snapshot")
                    expected=dict(before["state"],authorization_status="revoked",
                                  authorization_revision=original["revision"]+1)
                    need(revoked_snap["state"]==expected and
                         revoked_snap["authorization_sha256"]==cd.digest(revoked) and
                         revoked_snap["request"]==before["request"] and
                         revoked_snap["delivery_metadata"]==original_delivery and
                         revoked_snap["nonces"]==before["nonces"],"revocation changed original operation")
                    need(call("receiver","recover")["status"]=="hold" and
                         load(root/"station/denied-3")["code"]=="synthetic authority revoked",
                         "revoked authority admitted")
                    need(station_evidence(call("snapshot"))==station_evidence(revoked_snap) and operation()==op,
                         "revocation refusal mutated records")
                    stop(i2);stop(b2)
                    (root/"socket/broker.sock").unlink();(root/"station/broker-ready").unlink()
                    # Simulate a stale signed approved context without
                    # replacing the persisted revoked envelope or ledger.
                    replace(root/"station/authority-test.json",{"mode":"stale"})
                    b2=start_broker();i2=start_ingress()
                    need(call("receiver","recover")["status"]=="hold" and
                         load(root/"station/denied-4")["code"]=="authorization-rollback",
                         "stale authority bypassed durable revocation")
                    snap=call("snapshot");final=operation()
                    need(station_evidence(snap)==station_evidence(revoked_snap) and final==op and
                         count(root/"station/post-count")==4,"stale authority mutated original state")
                    agree_terminal(final,snap,original_delivery)
                    outcome="revoked-hold"
                if not expired_message:
                    need(not final["acknowledged"],"refused terminal became acknowledged")
                    for n in range(3,count(root/"station/post-count")+1):
                        need(load(root/"station"/("nonce-"+str(n)))["nonce"] not in snap["nonces"],
                             "denied nonce committed")
                need(count(root/"station/vault-count")==count(root/"station/delivery-count")==1
                     and count(root/"receiver/install-count")==0,"authority recovery repeated release/install")
                stop(i2);stop(b2)
                (root/"socket/broker.sock").unlink();(root/"station/broker-ready").unlink()
                retained_inventory(root)
                return {"case":case,"status":"PASS_DISPOSABLE_AUTHORITY_RECOVERY_ONLY",
                        "outcome":outcome,"request_id":op["request"]["request_id"],
                        "cancel_id":original_cancel["cancel_id"],"station_delivery_id":original_delivery["delivery_id"],
                        "receiver_delivery_id":None,"station_rotation":snap["state"]["rotation_required"],
                        "receiver_rotation":final["ledger"]["rotation_required"],
                        "station_authorization_status":snap["state"]["authorization_status"],
                        "station_authorization_revision":snap["state"]["authorization_revision"],
                        "posts":count(root/"station/post-count"),"vault_reads":1,"delivery_emissions":1,"installs":0,
                        "protocol_clock_simulated":expired_message or expired_authority,
                        "reboot":"NOT_RUN","native_admission":"SIMULATED","production_activation_authorized":False}
            replace(root/"station/fault.json",{"terminal":"receipt","before":False})
            replace(root/"ingress/fault.json",{"drop_delivery":False,"drop_terminal":False})
            b2=start_broker();i2=start_ingress()
            recovery=call("receiver","recover")
            need(recovery["status"]==expect,"fresh-process recovery failed")
            final=operation()
            need(final["acknowledged"] and final["ack_payload"]==op["ack_payload"],"original terminal changed")
            snap=call("snapshot")
            need(snap["operation_count"]==1 and snap["state"]["requests"][0]["status"]==want,
                 "wrong durable station result")
            agree_terminal(final,snap)
            nonce=load(root/"station/nonce-3")["nonce"]
            need(nonce!=first_nonce and nonce in snap["nonces"],"fresh nonce missing")
            posts=count(root/"station/post-count")
            need(posts==3,"unexpected terminal POST count")
            need(call("receiver","recover")["status"]==expect and
                 count(root/"station/post-count")==posts,"confirmed recovery sent another POST")
            installs=int(expect=="installed")
            need(count(root/"station/vault-count")==count(root/"station/delivery-count")==1
                 and count(root/"receiver/install-count")==installs,"duplicate or missing transfer/install")
            target=root/"receiver/project/state/mounts/persistent"/("2"*32)/"certificate-data/dns/cloudflare.ini"
            if installs:
                need(target.read_bytes()==b"dns_cloudflare_api_token = "+TOKEN+b"\n"
                     and stat.S_IMODE(target.stat().st_mode)==0o600
                     and (target.stat().st_uid,target.stat().st_gid)==(UID,GID),"private target differs")
            else:need(not target.exists(),"unexpected installed credential")
            for path in (root/"receiver/records").rglob("*"):
                if path.is_file():
                    raw=path.read_bytes()
                    need(TOKEN not in raw and base64.b64encode(TOKEN) not in raw,"secret in receiver records")
            result={"case":case,"status":"PASS_DISPOSABLE_SYNTHETIC_ONLY",
                    "host_id":original["host_id"],"installation_id":original["installation_id"],
                    "state_volume_id":original["state_volume_id"],"request_id":op["request"]["request_id"],
                    "terminal_id":op["ack_payload"].get("receipt_id",op["ack_payload"].get("cancel_id")),
                    "sender_pids":[i2.pid] if retained else [i.pid,i2.pid],
                    "broker_pids":[b2.pid] if retained else [b.pid,b2.pid],
                    "receiver_pids":[recovery["pid"]] if retained else [terminal["pid"],recovery["pid"]],
                    "vault_reads":1,"delivery_emissions":1,"installs":installs,
                    "posts":posts,"station_status":want,"nonce_after_commit":case.endswith("after-commit"),
                    "fresh_recovery_nonce":True,"real_tls":True,"real_unix_peer":True,"valid_wrong_peer_rejected":True,
                    "reboot":("OBSERVED" if retained and boot_id()!=retained["boot_id"] else "NOT_RUN"),
                    "native_admission":"SIMULATED","production_activation_authorized":False}
            if retained:
                stop(i2);stop(b2)
                (root/"socket/broker.sock").unlink();(root/"station/broker-ready").unlink()
                result["checkpoint_sha256"]=resume_sha
                retained_inventory(root,sync=True)
                save(root/"completed.json",result);sync_dir(root)
            return result
        finally:
            for p in reversed(children):stop(p)
            # Never forward raw child logs or exception values. Only the
            # bounded sanitized frame summary emitted by this launcher.
            for log in root.glob("child-*.log"):
                for line in log.read_bytes()[:65536].decode("ascii",errors="replace").splitlines():
                    if line.startswith("TEST_CHILD_FAILURE "):print(line,file=sys.stderr)
            listener.close()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable",action="store_true")
    parser.add_argument("--case",choices=CASES)
    parser.add_argument("--fixture-id")
    parser.add_argument("--fixture-validity-hours",type=int,help="explicit fresh persistent fixture validity (2..72); TLS one hour longer")
    parser.add_argument("--resume-checkpoint-sha256")
    parser.add_argument("--require-reboot",action="store_true")
    parser.add_argument("--child",nargs="+",help=argparse.SUPPRESS)
    args=parser.parse_args()
    check_network()
    if args.child:
        need(args.fixture_validity_hours is None,"child cannot select fixture validity")
        role,name,*extra=args.child
        root=Path(name)
        need(root.parent in (Path("/run"),PERSISTENT_PARENT) and root.name.startswith(PREFIX) and
             Path(__file__).resolve()==root/"launcher.py","not selected fresh fixture")
        secure_parent(root)
        need(load(root/"network.json")=={"net":os.readlink("/proc/self/ns/net")},"foreign child network namespace")
        if role=="ingress":ingress(root,int(extra[0]))
        elif role=="broker":broker(root)
        elif role=="receiver":receiver(root,extra[0])
        elif role=="snapshot":snapshot(root)
        else:need(False,"unknown role")
        return
    need(args.disposable and args.case and os.geteuid()==0,"explicit disposable root case required")
    os.umask(0o077)
    # Never inherit host configuration, credentials, proxies or Django settings.
    os.environ.clear();os.environ.update(child_env())
    need(args.case in TERMINAL_CASES or not args.fixture_id,"write-interruption cases use fresh ephemeral fixtures only")
    need(not args.resume_checkpoint_sha256 or args.fixture_id,"resume requires retained fixture ID")
    need(not args.require_reboot or args.resume_checkpoint_sha256,"reboot gate requires resume")
    print(json.dumps(run_case(args.case,args.fixture_id,args.resume_checkpoint_sha256,args.require_reboot,args.fixture_validity_hours),sort_keys=True))

if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        # No exception arguments, request bodies, local variables or token
        # text are emitted by children, including on failed startup.
        frames=traceback.extract_tb(exc.__traceback__)
        print("TEST_CHILD_FAILURE "+type(exc).__name__+" "+
              " ".join(Path(f.filename).name+":"+str(f.lineno)+":"+f.name
                       for f in frames[-6:]),file=sys.stderr)
        if "--child" not in sys.argv and type(exc) is RuntimeError:
            print(str(exc),file=sys.stderr)
        sys.exit(1)
