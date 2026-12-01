"""Resident B two-wheel successor: signed evidence reader, never an installer.

Caller supplies protected independent pins and exact archive/RECORD bytes.
Native measurement, signer custody, device inspection and authorization are
external gates. This module does not mount, execute, install, or grant authority.
"""
from __future__ import annotations
import base64
import csv
import hashlib
import io
import json
import re
import zipfile
from email.parser import BytesParser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from .resident_b_evidence_handoff import (HandoffDenied, reject, exact, sha,
    ident, device, canonical, OLD_REJECTED)
from .resident_b_two_wheel_pins import PRODUCER, CONTROLLERS

SCHEMA = "zog-host-install-resident-b-two-wheel-handoff-v4"
PREFIX = "usr/lib/python3.12/site-packages/"
HOST_PREFIX = "usr/lib/python3.15/site-packages/"
GRAPH = "65a6101ed5079a6f23490deccd45f9104d58ae2709ddf4e507d9fbccd3c71ecc"
PREVIOUS = "273de2a04a8a0b8d4db3005bca078639f3c2fdcd6f9e24a9619d2b0ca6947aab"
VERSIONS = {"box-control":"0.1.0","root-control":"0.1.0",
            "image-build":"0.2.0.dev5","dbus-next":"0.2.3"}
MODULES = {"box-control":"zog/box_control","root-control":"zog/root_control",
           "image-build":"zog/image_build","dbus-next":"dbus_next"}
ENTRIES = {"box-control":"zog.box_control.cli:main",
           "root-control":"zog.root_control.daemon:main"}
DEPS = {"box-control":["dbus-next==0.2.3","image-build==0.2.0.dev5"],
        "root-control":["box-control==0.1.0","dbus-next==0.2.3","image-build==0.2.0.dev5"],
        "image-build":[],"dbus-next":[]}
STAGES = {"box-control":"box-control-final","root-control":"root-control-final",
          "image-build":"resident312-image-build-final","dbus-next":"resident312-dbus-next-final"}
ROLES = ("selection","installed","mount","installer")
CONTEXT = ("host_id","installation_id","operation_id","state_volume_id","selected_slot",
           "generation_id","source_receipt_sha256","rootfs_manifest_sha256","root_partuuid",
           "root_devid","state_partuuid","state_filesystem_uuid","state_devid",
           "applications_partuuid","applications_devid","applications_filesystem_uuid")
AUTHORITY = {"generation_accepted":False,"installation_accepted":False,
             "boot_authorized":False,"service_activation_allowed":False,
             "rollback_authorized":False,"worker_submission_allowed":False}
OBS = "zog-resident-b-two-component-installed-observation-v1"
UNIT = "usr/lib/systemd/system/zog-root-control.service"
RUNNER_ARTIFACT_SHA = "c154d6f4573d3d07d57a68518637c304fdfacddf50bbd0b9c6d6ce9da97d5f97"
RUNNER_WHEELS = {
    "box-control":"47a7b406ca4f59338566d8556ce36380131c637f7a530eb26daf9a062405286d",
    "root-control":"18a81eff77963b56d601db85d01e1bea2591dada672e557936a149bb282e4fed",
    "image-build":"0aa47f714fa81eaf53a8012d225f07db009df9caee79c21f8054dbcf2438a953",
    "dbus-next":"032f149d01c584ea494c309d94d531ec8d4f7e868e2059b9dadd6a93d21afd3a"}
PREVIOUS_RUNNER_ARTIFACT_SHA = "5065b00c797fee9fa110ef6cbd9f01681151da4c1c69b791def91539e50ba4b7"
PREVIOUS_RUNNER_WHEELS = {
    "box-control":"2e4c933ae882c2084ce46f9b825f5e059ef7cca5dc4c1259b7326f2c86e3733d",
    "root-control":"83e608250797d0154f4fb05671a72b24f22731b948758473ffa2348a14fb3c3c",
    "image-build":"a3059f87fe06bd5e70340b7a4ada6889fdb8ea6a4ba3b533e2b0276fed0c7754",
    "dbus-next":"d6256e23ee3275ec72cd36aaa7f4cf8c7587cba68892da5b7c9daec4c4e1cbfd"}
EARLIER_RUNNER_ARTIFACT_SHA = "1bc233e2c31ac6439c3b039977cceb746fef319dd3848bde2b05ca0e7e7aaebd"
EARLIER_RUNNER_WHEELS = {
    "box-control":"436269d642f5b229b766f880c335748ab67e42099b2809280f36657d1f6bbe45",
    "root-control":"b74239f90e2c793c78f48c2b13bd8212fbb19efe0c0a1024cd57d9fe48147e32",
    "image-build":"e5ff26e9aab35458c76b66095ba88d658c064c7079c77b1b34f2784d283b2323",
    "dbus-next":"79318a72e1c66b52e5984dfbf890252cf0f7da13f96a704d3cf5df77837c68a2"}
REJECTED_WHEELS = { *RUNNER_WHEELS.values(), *PREVIOUS_RUNNER_WHEELS.values(), *EARLIER_RUNNER_WHEELS.values(),
    "392dd9347b9542a71dc5bf52307fca2c031d44e0c0ed36707182bcb78b0d444c",
    "6998879a6b59d01b21f4495539807df326da335ff1a73db065a962b83df8f78d"}
def need(condition, message):
    if not condition: reject(message)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def commitment(value):
    return digest(canonical(value))

def safe(path):
    need(type(path) is str and path and not path.startswith("/") and "\\" not in path
         and all(p not in ("",".","..") for p in path.split("/")), "unsafe relative path")
    return path

def signed(envelope, key, role):
    exact(envelope,("schema","claim","signature"),role)
    schema=SCHEMA+"-"+role
    need(envelope["schema"]==schema,"foreign or historical receipt schema")
    try:
        signature=base64.b64decode(envelope["signature"],validate=True)
        need(len(signature)==64 and base64.b64encode(signature).decode()==envelope["signature"],
             "noncanonical signature")
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
            signature,schema.encode()+b"\0"+canonical(envelope["claim"]))
    except (ValueError,TypeError,InvalidSignature) as exc:
        raise HandoffDenied("unverified "+role+" signature") from exc
    need(type(envelope["claim"]) is dict,"missing signed claim")
    return envelope["claim"]

def _record(raw, own, *, installed=False, script=None):
    need(type(raw) is bytes and 0<len(raw)<=8*1024*1024,"missing/oversized RECORD bytes")
    result={}
    for row in csv.reader(io.StringIO(raw.decode("utf-8")),strict=True):
        need(len(row)==3,"malformed RECORD row")
        p,h,n=row
        if installed and script and p=="../../../bin/"+script:
            path="usr/bin/"+script
        else:
            safe(p)
            path=PREFIX+p if installed else p
        need(path not in result,"duplicate RECORD member")
        if p==own:
            need(not h and not n,"RECORD self row must be empty")
            result[path]=None
        else:
            need(h.startswith("sha256=") and n.isascii() and n.isdecimal() and str(int(n))==n,
                 "unhashed RECORD member")
            rawhash=base64.urlsafe_b64decode(h[7:]+"=")
            need(len(rawhash)==32 and base64.urlsafe_b64encode(rawhash).decode().rstrip("=")==h[7:],
                 "invalid RECORD digest")
            result[path]=(rawhash.hex(),int(n))
    need((PREFIX+own if installed else own) in result,"missing RECORD self row")
    return result

def _launcher(entry):
    return ("#!/usr/bin/python3.12\n# -*- coding: utf-8 -*-\nimport re\nimport sys\nfrom "+
        entry.split(":")[0]+' import main\nif __name__ == "__main__":\n'
        '    sys.argv[0] = re.sub(r"(-script\\.pyw|\\.exe)?$", "", sys.argv[0])\n'
        "    sys.exit(main())\n").encode()

def _wheel(name, raw, installed_record, claim, files, *, runner_launcher=None):
    version=VERSIONS[name]
    dist=name.replace("-","_")+"-"+version+".dist-info/"
    record=dist+"RECORD"
    exact(claim,("archive_sha256","record_sha256","metadata_sha256","record_members",
                 "stage_receipt_sha256"),"wheel receipt")
    need(type(raw) is bytes and 0<len(raw)<=128*1024*1024,"missing wheel archive")
    need(digest(raw)==sha(claim["archive_sha256"]), "wrong archive bytes")
    if runner_launcher is not None:
        # Only the separate CI audit uses this branch. Never normalize a
        # runner script/RECORD or return a signed installation result here.
        need(digest(raw)==RUNNER_WHEELS[name], "not exact retained runner wheel")
    else:
        need(digest(raw) not in REJECTED_WHEELS,"known CI/surrogate wheel archive")
    need(type(installed_record) is bytes and digest(installed_record)==sha(claim["record_sha256"]),
         "wrong installed RECORD bytes")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos=archive.infolist()
        need(0<len(infos)<=20000 and sum(i.file_size for i in infos)<=256*1024*1024,
             "wheel archive bounds")
        names=set()
        payload={}
        for i in infos:
            p=safe(i.filename)
            need(p not in names and not i.is_dir() and
                 (i.external_attr>>16)&0o170000 in (0,0o100000),"duplicate or nonregular archive entry")
            names.add(p)
            need(p.startswith((MODULES[name]+"/",dist)) or
                 (name=="dbus-next" and p=="dbus_next.py"),"foreign wheel member")
            need(not p.endswith((".pyc",".pth",".so")) and "__pycache__" not in p.split("/"),"unreviewed bytecode, import hook or extension")
            payload[p]=archive.read(i)
        need({record,dist+"METADATA",dist+"WHEEL"}<=names,"missing wheel metadata")
        entries=_record(payload[record],record)
        need(set(entries)==names,"wheel archive RECORD inventory differs")
        for p,v in entries.items():
            if v is not None: need(v==(digest(payload[p]),len(payload[p])),"wheel archive RECORD bytes differ")
        meta=BytesParser().parsebytes(payload[dist+"METADATA"])
        wheel=BytesParser().parsebytes(payload[dist+"WHEEL"])
        need(meta.get_all("Name")==[name] or meta.get_all("Name")==[name.replace("-","_")],
             "wheel distribution name differs")
        need(meta.get_all("Version")==[version] and wheel.get_all("Tag")==["py3-none-any"]
             and wheel.get_all("Root-Is-Purelib")==["true"],"wheel version or ABI differs")
        from packaging.requirements import Requirement
        requirements=[str(Requirement(r)) for r in meta.get_all("Requires-Dist",[])]
        expected=DEPS[name]+(['pytest>=8; extra == "test"'] if name in ENTRIES else [])
        need(sorted(requirements)==sorted(expected),"unselected wheel dependency closure")
        need(digest(payload[dist+"METADATA"])==sha(claim["metadata_sha256"]),"wheel metadata digest differs")
        if name in CONTROLLERS:
            pinned=CONTROLLERS[name]
            need({p for p in names if p.startswith(MODULES[name]+"/")}==set(pinned["files"]),
                 "controller source member set differs")
            for p,pin in pinned["files"].items():
                b=payload[p]
                blob=hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
                need(blob==pin["git_blob"] and files[PREFIX+p]["mode"]==int(pin["mode"][-3:],8),
                     "controller original source bytes/mode differ")
            for leaf,h in pinned["rights"].items():
                need(digest(payload[dist+"licenses/"+leaf])==h,"controller rights bytes differ")
            ep=payload[dist+"entry_points.txt"].decode()
            import configparser
            parser=configparser.ConfigParser(interpolation=None,strict=True)
            parser.read_string(ep)
            need(parser.sections()==["console_scripts"] and dict(parser["console_scripts"])=={name:ENTRIES[name]},
                 "controller entrypoint differs")
        installed=_record(installed_record,record,installed=True,script=name if name in ENTRIES else None)
        expected_paths={PREFIX+p for p in names}
        if name in ENTRIES: expected_paths.add("usr/bin/"+name)
        need(set(installed)==expected_paths and type(claim["record_members"]) is int and
             claim["record_members"]==len(installed),"installed RECORD ownership differs from archive")
        for p,v in installed.items():
            need(p in files,"installed RECORD member absent from signed inventory")
            row=files[p]
            if v is None:
                need(row["sha256"]==digest(installed_record) and row["size"]==len(installed_record),
                     "installed RECORD self inventory differs")
            elif p.startswith("usr/bin/"):
                b=_launcher(ENTRIES[name])
                if runner_launcher is not None:
                    expected=b.replace(b"#!/usr/bin/python3.12\n",
                        b"#!/opt/hostedtoolcache/Python/3.12.16/x64/bin/python\n",1)
                    need(runner_launcher==expected,"foreign runner launcher")
                    b=runner_launcher
                need(v==(digest(b),len(b)) and row["mode"]==0o755,"wrong controller launcher")
            else:
                b=payload[p[len(PREFIX):]]
                need(v==(digest(b),len(b)),"installed bytes do not match original wheel")
            if v is not None: need(v==(row["sha256"],row["size"]),"installed byte inventory differs")
    return set(installed)

def _import_inventory(files, ownership, setuptools_owners=frozenset()):
    """Reject shadows and import hooks even when re-signed and re-hashed."""
    from .resident_b_setuptools_hook import HOOK
    for p in files:
        if p==HOOK:
            need(p in setuptools_owners, "unverified setuptools startup hook")
            continue
        for abi, prefix in (("3.12",PREFIX),("3.15",HOST_PREFIX)):
            lib="usr/lib/python"+abi+"/"
            if p=="usr/lib/python"+abi.replace(".","")+".zip":
                reject("uninspected import ZIP")
            if not p.startswith(lib):
                continue
            rel=p[len(lib):]
            for base in ("site-packages/","lib-dynload/",""):
                if not rel.startswith(base):
                    continue
                item=rel[len(base):]
                head=item.split("/",1)[0]
                stem=head.split(".",1)[0]
                if head.endswith(".pth") or stem in ("sitecustomize","usercustomize"):
                    reject("unselected import-path hook")
                if stem=="_distutils_hack" or (abi=="3.12" and stem in ("setuptools","distutils")):
                    need(abi=="3.12" and base=="site-packages/" and head==stem
                         and p in setuptools_owners, "unselected setuptools or distutils module")
                    break
                if abi=="3.12" and base=="site-packages/" and head.startswith("setuptools-"):
                    need(p in setuptools_owners,"unrecorded setuptools metadata")
                    break
                names={"zog","dbus_next"} if abi=="3.12" else {"zog","cryptography"}
                if stem not in names:
                    continue
                need(base=="site-packages/" and head==stem and "/" in item,
                     "foreign import root or module shadow")
                if abi=="3.12":
                    need(p in ownership, "unrecorded controller namespace member")
                elif stem=="zog":
                    parts=item.split("/")
                    need(len(parts)>=3 and parts[1] in ("host_install","host_identify","host_discover"),
                         "foreign Host namespace member")
                break
            if p.startswith(PREFIX):
                item=p[len(PREFIX):]
                need(not item.startswith("zog-"),"aggregate distribution shadow")
                if any(item.startswith(n.replace("-","_")+"-") for n in VERSIONS):
                    need(p in ownership,"unrecorded wheel metadata")

def _runtime(value, files, *, host):
    exact(value,("version","soabi","executable","resolved_executable","isolated","sys_path",
                 "imports","launchers","elf_roots","elf") + (() if host else ("setuptools_startup",)),"runtime observation")
    abi="3.15" if host else "3.12"
    opposite="3.12" if host else "3.15"
    prefix=HOST_PREFIX if host else PREFIX
    executable="usr/bin/python3" if host else "usr/bin/python3.12"
    resolved="usr/bin/python3.15" if host else executable
    need(value["version"]==("3.15.0rc2" if host else "3.12.16")
         and value["soabi"]=="cpython-"+abi.replace(".","")+"-x86_64-linux-gnu"
         and value["executable"]==executable and value["resolved_executable"]==resolved
         and value["isolated"] is True,"wrong selected interpreter/ABI")
    need(resolved in files and files[resolved]["mode"]==0o755,"missing executable interpreter bytes")
    paths=value["sys_path"]
    required_paths=["/usr/lib/python"+abi,"/usr/lib/python"+abi+"/lib-dynload",
                    "/"+prefix.rstrip("/")]
    zip_placeholder="/usr/lib/python"+abi.replace(".","")+".zip"
    need(type(paths) is list and paths in (required_paths,[zip_placeholder,*required_paths]),
         "foreign or incomplete isolated import search path")
    imports=value["imports"]
    stdlib={"_ssl","_sqlite3","_hashlib"}
    rust="cryptography.hazmat.bindings._rust"
    required=stdlib | ({"zog.host_install","zog.host_identify","zog.host_discover","cryptography",rust}
              if host else {"zog.box_control.cli","zog.root_control.daemon","zog.image_build","dbus_next"})
    need(type(imports) is dict and required<=set(imports),"missing effective import origins")
    for module,p in imports.items():
        safe(p)
        need(p in files and p.startswith("usr/lib/python"+abi+"/") and not p.endswith(".pyc"),
             "foreign or missing effective import origin")
        if module.startswith("_") and module in ("_ssl","_sqlite3","_hashlib"):
            need(p=="usr/lib/python"+abi+"/lib-dynload/"+module+"."+value["soabi"]+".so",
                 "wrong extension ABI")
        elif host and module==rust:
            stem=prefix+rust.replace(".","/")
            need(p in (stem+".abi3.so",stem+"."+value["soabi"]+".so"),
                 "missing or wrong cryptography native extension ABI")
        elif module in required:
            stem=prefix+module.replace(".","/")
            need(p in (stem+".py",stem+"/__init__.py"),"redirected effective module")
    scripts=({"host-install","host-discover","host-discover-recovery","host-discover-supervisor"} if host else set(ENTRIES))
    need(type(value["launchers"]) is dict and set(value["launchers"])==scripts,"missing runtime launchers")
    for name,row in value["launchers"].items():
        exact(row,("interpreter","sha256"),"launcher observation")
        need(row["interpreter"]=="/"+executable and row["sha256"]==files["usr/bin/"+name]["sha256"]
             and files["usr/bin/"+name]["mode"]==0o755,"wrong launcher observation")
    graph=value["elf"]
    roots=value["elf_roots"]
    lib="usr/lib/libpython"+abi+".so.1.0"
    ext={p for p in files if p.startswith(("usr/lib/python"+abi+"/lib-dynload/",prefix)) and p.endswith(".so")}
    need({p for p in imports.values() if p.endswith(".so")}<=ext,"extension outside native inventory")
    need(type(graph) is dict and type(roots) is list and len(roots)==len(set(roots))
         and {resolved,lib,*ext}<=set(roots),"missing ELF root/extension evidence")
    # Each independently measured ELF node carries its full DT_NEEDED list,
    # SONAME and chosen loader/target edges; no unresolved library or ABI crossing.
    visited=set()
    pending=list(roots)
    while pending:
        p=pending.pop()
        if p in visited: continue
        visited.add(p)
        safe(p)
        need(p in graph and p in files and opposite not in p,"unresolved or cross-ABI ELF")
        row=graph[p]
        exact(row,("sha256","machine","soname","interpreter","needed"),"ELF node")
        need(row["sha256"]==files[p]["sha256"] and row["machine"]=="EM_X86_64"
             and type(row["needed"]) is dict,"wrong ELF byte/architecture evidence")
        if row["interpreter"] is not None:
            loader=safe(row["interpreter"])
            need(loader in graph and loader in files,"missing ELF loader")
            pending.append(loader)
        for soname,target in row["needed"].items():
            need(type(soname) is str and soname and "/" not in soname and target in graph
                 and graph[target]["soname"]==soname,"unresolved DT_NEEDED/SONAME")
            pending.append(target)
    need(visited==set(graph) and graph[resolved]["interpreter"] is not None
         and graph[resolved]["needed"].get("libpython"+abi+".so.1.0")==lib,
         "incomplete interpreter loader closure")
    libraries={"_ssl":("libssl.so.","libcrypto.so."),"_sqlite3":("libsqlite3.so.",),
               "_hashlib":("libcrypto.so.",)}
    if host: libraries[rust]=("libcrypto.so.",)
    for extname,sonames in libraries.items():
        needed=graph[imports[extname]]["needed"]
        need(all(any(n.startswith(s) for n in needed) for s in sonames),
             "missing selected native extension libraries: "+extname)
    crypto_targets={target for m in libraries for n,target in graph[imports[m]]["needed"].items()
                    if n.startswith("libcrypto.so.")}
    need(len(crypto_targets)==1,"native OpenSSL dependency differs within interpreter")

def verify(handoff, pins, *, wheel_archives, installed_records, package_receipts, canonical_package_receipts,
           canonical_manifest, canonical_bridge, setuptools_archive, setuptools_record):
    """Return source reconciliation only; signed reports are not live measurement."""
    try:
        return _verify(handoff,pins,wheel_archives,installed_records,package_receipts,canonical_package_receipts,
                       canonical_manifest,canonical_bridge,setuptools_archive,setuptools_record)
    except HandoffDenied:
        raise
    except (KeyError,TypeError,ValueError,AttributeError,UnicodeError,zipfile.BadZipFile,
            csv.Error,OverflowError) as exc:
        raise HandoffDenied("malformed or incomplete Resident B successor evidence") from exc

def _verify(handoff,pins,archives,records,package_receipts,canonical_package_receipts,manifest_raw,bridge,
            setuptools_archive,setuptools_record):
    exact(handoff,("schema","authority",*ROLES),"successor handoff")
    need(handoff["schema"]==SCHEMA and handoff["authority"]==AUTHORITY
         and all(v is False for v in handoff["authority"].values()),"not source-only successor")
    exact(pins,("schema","context","keys","installer_receipt_sha256","corrected_predecessor",
                "compiler_receipt_sha256","compiler_project_id","compiler_operation_id","native_admission",
                "bridge_sha256","generation_record","generation_project_id","generation_host_id"),"protected pins")
    need(pins["schema"]==SCHEMA+"-external-pins","wrong independent pins schema")
    ctx=pins["context"]
    exact(ctx,CONTEXT,"installation context")
    for k in ("host_id","installation_id","operation_id","state_volume_id","root_partuuid",
              "state_partuuid","state_filesystem_uuid","applications_partuuid","applications_filesystem_uuid"):
        ident(ctx[k])
    for k in ("root_devid","state_devid","applications_devid"): device(ctx[k])
    for k in ("generation_id","source_receipt_sha256","rootfs_manifest_sha256"): sha(ctx[k])
    need(ctx["selected_slot"] in ("HOST-A","HOST-B") and ctx["generation_id"] not in (OLD_REJECTED,PREVIOUS)
         and len({ctx[k] for k in ("root_partuuid","state_partuuid","applications_partuuid")})==3
         and len({ctx[k] for k in ("root_devid","state_devid","applications_devid")})==3
         and ctx["state_filesystem_uuid"]!=ctx["applications_filesystem_uuid"],"foreign or aliased storage")
    predecessor=sha(pins["corrected_predecessor"])
    need(predecessor not in (OLD_REJECTED,PREVIOUS,ctx["generation_id"]),"unaccepted historical predecessor")
    need(pins["compiler_receipt_sha256"]=="a205c07bde4e6cf61e48061affd9a0b40c3a101e18dff67a9871995a3a2afafc",
         "wrong original compiler receipt")
    for k in ("compiler_project_id","compiler_operation_id"): ident(pins[k])
    from .resident_b_stage_binding import admission, reconcile
    from .resident_b_setuptools_hook import STAGE as SETUPTOOLS_STAGE, verify_setuptools
    admission(pins)
    exact(pins["keys"],ROLES,"independent signer keys")
    keys=[bytes.fromhex(pins["keys"][r]) for r in ROLES]
    need(all(len(k)==32 for k in keys) and len(set(keys))==4,"signer custody not distinct")
    claims={r:signed(handoff[r],pins["keys"][r],r) for r in ROLES}
    for r,c in claims.items():
        need(c.get("context")==ctx,"foreign generation, Host, installation, storage or slot in "+r)
    receipt=claims["installer"]
    need(commitment(handoff["installer"])==sha(pins["installer_receipt_sha256"]),
         "installer receipt absent, stale or substituted")
    exact(receipt,("context","producer","selection_sha256","installed_sha256","mount_sha256",
                   "wheel_archives","stage_receipts","bridge_sha256","setuptools_archive_sha256","status"),"installer receipt")
    need(receipt["producer"]==PRODUCER and receipt["status"]=="observed-no-activation"
         and receipt["bridge_sha256"]==pins["bridge_sha256"],
         "wrong installer source or authority")
    for r in ("selection","installed","mount"):
        need(receipt[r+"_sha256"]==commitment(handoff[r]),"installer receipt fails to bind "+r)
    sel=claims["selection"]
    exact(sel,("context","producer","controller_sources","corrected_predecessor","compiler_receipt_sha256",
               "compiler_project_id","compiler_operation_id","stage_graph","status","native_admission",
               "bridge_sha256","generation_record","generation_project_id","generation_host_id"),"selection")
    need(sel["producer"]==PRODUCER and sel["status"]=="selected-input-no-activation"
         and sel["controller_sources"]=={n:{k:v[k] for k in ("revision","archive_sha256")} for n,v in CONTROLLERS.items()}
         and all(sel[k]==pins[k] for k in ("corrected_predecessor","compiler_receipt_sha256","compiler_project_id","compiler_operation_id",
                                           "native_admission","bridge_sha256","generation_record","generation_project_id","generation_host_id"))
         and type(sel["stage_graph"]) is dict and len(sel["stage_graph"])==29
         and commitment(sel["stage_graph"])==GRAPH,"wrong source or native-input selection")
    exact(receipt["stage_receipts"],sel["stage_graph"],"package stage receipts")
    for h in receipt["stage_receipts"].values(): sha(h)
    need(len(set(receipt["stage_receipts"].values()))==29,"duplicate package receipt")
    exact(package_receipts,sel["stage_graph"],"signed stage observations")
    exact(canonical_package_receipts,sel["stage_graph"],"original package receipt bytes")
    original_hashes=set()
    for stage,envelope in package_receipts.items():
        need(commitment(envelope)==receipt["stage_receipts"][stage],"stage receipt commitment differs")
        row=signed(envelope,pins["keys"]["installed"],"package")
        exact(row,("context","producer","stage","canonical_receipt_sha256","output_manifest_sha256",
                   "dependencies","wheel_sha256","status","bridge_sha256","canonical_stage"),"signed package observation")
        raw=canonical_package_receipts[stage]
        need(type(raw) is bytes and raw and digest(raw)==sha(row["canonical_receipt_sha256"])
             and row["canonical_receipt_sha256"] not in original_hashes,
             "missing, foreign or duplicate original package receipt")
        original_hashes.add(row["canonical_receipt_sha256"])
        sha(row["output_manifest_sha256"])
        expected_edges={kind:{dep:receipt["stage_receipts"][dep] for dep in edges}
                        for kind,edges in sel["stage_graph"][stage].items()}
        wheel_names=[n for n,s in STAGES.items() if s==stage]
        expected_wheel=receipt["wheel_archives"][wheel_names[0]] if wheel_names else (
            receipt["setuptools_archive_sha256"] if stage==SETUPTOOLS_STAGE else None)
        need(row["bridge_sha256"]==pins["bridge_sha256"] and row["canonical_stage"]==bridge["stages"][stage]
             and row["canonical_receipt_sha256"]==row["canonical_stage"]["canonical_receipt_sha256"]
             and row["output_manifest_sha256"]==row["canonical_stage"]["output_manifest_sha256"],"foreign canonical stage claim")
        need(row["context"]==ctx and row["producer"]==PRODUCER and row["stage"]==stage
             and row["dependencies"]==expected_edges and row["wheel_sha256"]==expected_wheel
             and row["status"]=="observed-package-receipt-no-activation",
             "foreign, stale or incomplete stage dependency receipt")
    installed=claims["installed"]
    exact(installed,("context","producer_observation","files","wheels","controller_runtime","host_runtime",
                     "stage_receipts","setuptools","status"),"installed observation")
    need(installed["stage_receipts"]==receipt["stage_receipts"] and installed["status"]=="observed-no-activation",
         "wrong installed package closure")
    files=installed["files"]
    need(type(files) is dict and files,"missing native inventory")
    for path,row in files.items():
        safe(path)
        need(path.startswith("usr/"),"foreign installed path")
        exact(row,("sha256","size","mode","uid","gid"),"installed byte inventory")
        sha(row["sha256"])
        need(type(row["size"]) is int and row["size"]>=0 and type(row["mode"]) is int
             and 0<=row["mode"]<=0o777 and not row["mode"]&0o022
             and type(row["uid"]) is int and row["uid"]==0 and type(row["gid"]) is int and row["gid"]==0,
             "unprotected installed byte inventory")
    for obj in (installed["wheels"],receipt["wheel_archives"],archives,records):
        exact(obj,VERSIONS,"complete separate wheel closure")
    ownership={}
    for n,w in installed["wheels"].items():
        need(w["archive_sha256"]==receipt["wheel_archives"][n] and
             w["stage_receipt_sha256"]==receipt["stage_receipts"][STAGES[n]],"wheel not bound to installer/package receipt")
        for p in _wheel(n,archives[n],records[n],w,files):
            need(p not in ownership,"overlapping installed wheel ownership")
            ownership[p]=n
    need(len(set(receipt["wheel_archives"].values()))==4,"duplicate archive receipts")
    stage_owners=reconcile(pins,bridge,manifest_raw,sel["stage_graph"],canonical_package_receipts,files,ownership)
    setup=installed["setuptools"]
    need(setup["archive_sha256"]==receipt["setuptools_archive_sha256"] and
         setup["stage_receipt_sha256"]==receipt["stage_receipts"][SETUPTOOLS_STAGE],
         "setuptools archive not bound to selected stage and installer")
    from .resident_b_setuptools_hook import reject_runner_archive
    reject_runner_archive(setuptools_archive)
    setup_owners=verify_setuptools(setuptools_archive,setuptools_record,setup,files,stage_owners,
                                   installed["controller_runtime"]["setuptools_startup"])
    need(not(setup_owners & set(ownership)),"setuptools overlaps selected controller wheel")
    _import_inventory(files,ownership,setup_owners)
    obs=installed["producer_observation"]
    exact(obs,("schema","status","wheel_components","installed_member_owners","source_revisions",
               "dependency_receipts_verified","effective_import_origins_verified","native_abi_and_loader_verified",
               "generation_accepted","installation_accepted","root_owned_files_checked"),"producer observation")
    need(obs["schema"]==OBS and obs["status"]=="SEPARATE_COMPONENT_BYTES_COHERENT_UNAUTHENTICATED"
         and obs["root_owned_files_checked"] is True and all(obs[k] is False for k in
         ("dependency_receipts_verified","effective_import_origins_verified","native_abi_and_loader_verified",
          "generation_accepted","installation_accepted")) and obs["source_revisions"]=={n:v["revision"] for n,v in CONTROLLERS.items()}
         and obs["installed_member_owners"]=={p:n for p,n in ownership.items() if n in CONTROLLERS},
         "producer observation differs from signed native inventory")
    exact(obs["wheel_components"],CONTROLLERS,"two controller observations")
    for n,c in obs["wheel_components"].items():
        w=installed["wheels"][n]
        need(c=={"RECORD_sha256":w["record_sha256"],"RECORD_members":w["record_members"],
                 "metadata_sha256":w["metadata_sha256"],"dependencies":sorted(DEPS[n]+['pytest>=8; extra == "test"']),
                 "entrypoint":ENTRIES[n]},"component observation mismatch")
    _runtime(installed["controller_runtime"],files,host=False)
    _runtime(installed["host_runtime"],files,host=True)
    for module in ("zog.box_control.cli","zog.root_control.daemon","zog.image_build","dbus_next"):
        name={"zog.box_control.cli":"box-control","zog.root_control.daemon":"root-control",
              "zog.image_build":"image-build","dbus_next":"dbus-next"}[module]
        need(ownership.get(installed["controller_runtime"]["imports"][module])==name,
             "effective import not owned by selected wheel")
    def crypto(runtime):
        return {p for n,p in runtime["elf"][runtime["imports"]["_hashlib"]]["needed"].items() if n.startswith("libcrypto.so.")}
    need(crypto(installed["controller_runtime"])==crypto(installed["host_runtime"]),
         "controller and Host OpenSSL closure differs")
    for rt in (installed["controller_runtime"],installed["host_runtime"]):
        for row in rt["elf"].values():
            for soname,target in row["needed"].items():
                expected=("openssl-final" if soname.startswith(("libcrypto.so.","libssl.so."))
                          else "sqlite-final" if soname.startswith("libsqlite3.so.") else None)
                if expected is not None:
                    need(stage_owners.get(target)==expected,
                         "selected native library is not owned by its canonical stage")
    mount=claims["mount"]
    exact(mount,("context","root_read_only","state_mount_verified","applications_mount_verified",
                 "state_mode","state_uid","state_gid","private_state_mode","root_control_unit_sha256",
                 "root_control_enabled","status"),"mount observation")
    need(mount["root_read_only"] is True and mount["state_mount_verified"] is True
         and mount["applications_mount_verified"] is True and mount["state_mode"]==0o755
         and mount["private_state_mode"]==0o700 and mount["state_uid"]==mount["state_gid"]==0
         and mount["root_control_unit_sha256"]==files[UNIT]["sha256"] and files[UNIT]["mode"]==0o644
         and mount["root_control_enabled"] is False and mount["status"]=="protected-kernel-observation",
         "storage or inert unit observation differs")
    return {"handoff":"TWO_WHEEL_SIGNED_EVIDENCE_CONSISTENT_SOURCE_ONLY",
            "installer_receipt_sha256":pins["installer_receipt_sha256"],**AUTHORITY}
