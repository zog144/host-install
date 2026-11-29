"""Synthetic signed successor; exact producer source paths, no native authority."""
import base64
import copy
import csv
import importlib.util
import io
import os
from pathlib import Path
import sys
import uuid
import zipfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from zog.host_install import resident_b_two_wheel_evidence as h

def load(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def record(payload,self_path):
    out=io.StringIO()
    writer=csv.writer(out,lineterminator="\n")
    for p,b in sorted(payload.items()):
        writer.writerow((p,"sha256="+base64.urlsafe_b64encode(bytes.fromhex(h.digest(b))).decode().rstrip("="),len(b)))
    writer.writerow((self_path,"",""))
    return out.getvalue().encode()

@pytest.fixture
def candidate(tmp_path):
    selected=os.environ.get("ZOG_RESIDENT_B_PRODUCER")
    if not selected:
        if os.environ.get("REQUIRE_RESIDENT_AGGREGATE_SOURCES") == "1":
            pytest.fail("dedicated successor gate requires exact producer checkout")
        pytest.skip("exact successor producer fixture is exercised in dedicated two-version workflow")
    producer=Path(selected).resolve()
    sys.path.insert(0,str(producer))
    try:
        fixture=load(producer/"tests/test_resident_b_two_component_wheels.py","producer_two_wheels")
        native=load(producer/"tools/verify_resident_b_native_input_closure.py","producer_graph")
        root,pin=fixture.stage(tmp_path)
        observation=fixture.verify.inspect_installed(root)
        graph=native.closure()
    finally:
        sys.path.remove(str(producer))
    # Synthetic root ownership claim, NOT a physical measurement.
    observation["root_owned_files_checked"]=True
    assert h.commitment(graph)==h.GRAPH and len(graph)==29
    assert h.CONTROLLERS=={n:{"revision":v["revision"],"archive_sha256":v["archive_sha256"],
        "files":v["files"],"rights":pin["wheels"][n]["original_rights_sha256"]}
        for n,v in pin["controllers"].items()}
    guid=lambda:str(uuid.uuid4())
    keys={r:Ed25519PrivateKey.generate() for r in h.ROLES}
    def sign(role,claim):
        schema=h.SCHEMA+"-"+role
        key=keys["installed" if role=="package" else role]
        return {"schema":schema,"claim":copy.deepcopy(claim),"signature":base64.b64encode(
            key.sign(schema.encode()+b"\0"+h.canonical(claim))).decode()}
    ctx={k:guid() for k in ("host_id","installation_id","operation_id","state_volume_id",
        "root_partuuid","state_partuuid","state_filesystem_uuid","applications_partuuid",
        "applications_filesystem_uuid")}
    ctx.update(selected_slot="HOST-B",generation_id="a"*64,source_receipt_sha256="b"*64,
        rootfs_manifest_sha256="c"*64,root_devid="253:4",state_devid="253:6",applications_devid="253:7")
    pins={"schema":h.SCHEMA+"-external-pins","context":ctx,
        "keys":{r:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex() for r,k in keys.items()},
        "corrected_predecessor":"d"*64,
        "compiler_receipt_sha256":"a205c07bde4e6cf61e48061affd9a0b40c3a101e18dff67a9871995a3a2afafc",
        "compiler_project_id":guid(),"compiler_operation_id":guid()}
    files={}; archives={}; records={}; wheels={}
    def put(p,b=None,mode=0o644):
        b=b if b is not None else p.encode()
        files[p]={"sha256":h.digest(b),"size":len(b),"mode":mode,"uid":0,"gid":0}
        return p
    for n,version in h.VERSIONS.items():
        dist=n.replace("-","_")+"-"+version+".dist-info/"
        recordname=dist+"RECORD"
        if n in h.CONTROLLERS:
            paths=[p for p,owner in observation["installed_member_owners"].items() if owner==n]
            payload={p[len(h.PREFIX):]:(root/p).read_bytes() for p in paths
                     if p.startswith(h.PREFIX) and not p.endswith("/RECORD")}
            records[n]=(root/h.PREFIX/recordname).read_bytes()
            for p in paths: put(p,(root/p).read_bytes(),(root/p).stat().st_mode&0o777)
        else:
            payload={h.MODULES[n]+"/__init__.py":b"# synthetic dependency\n",
                dist+"METADATA":("Metadata-Version: 2.1\nName: "+n+"\nVersion: "+version+"\n\n").encode(),
                dist+"WHEEL":b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n"}
            records[n]=record(payload,recordname)
            for p,b in payload.items(): put(h.PREFIX+p,b)
            put(h.PREFIX+recordname,records[n])
        output=io.BytesIO()
        with zipfile.ZipFile(output,"w") as z:
            for p,b in payload.items(): z.writestr(p,b)
            z.writestr(recordname,record(payload,recordname))
        archives[n]=output.getvalue()
        wheels[n]={"archive_sha256":h.digest(archives[n]),"record_sha256":h.digest(records[n]),
            "metadata_sha256":h.digest(payload[dist+"METADATA"]),
            "record_members":len(payload)+1+(n in h.CONTROLLERS)}
    def runtime(host):
        abi="3.15" if host else "3.12"
        prefix="usr/lib/python"+abi+"/site-packages/"
        exe="usr/bin/python3" if host else "usr/bin/python3.12"
        resolved="usr/bin/python3.15" if host else exe
        put(resolved,mode=0o755)
        lib=put("usr/lib/libpython"+abi+".so.1.0")
        loader=put("usr/lib/ld-linux-x86-64.so.2")
        soabi="cpython-"+abi.replace(".","")+"-x86_64-linux-gnu"
        names=("zog.host_install","zog.host_identify","zog.host_discover","cryptography") if host else (
            "zog.box_control.cli","zog.root_control.daemon","zog.image_build","dbus_next")
        imports={}
        for m in names:
            path=prefix+m.replace(".","/")+(".py" if m.endswith((".cli",".daemon")) else "/__init__.py")
            if path not in files: put(path)
            imports[m]=path
        elf={}
        def node(p,soname=None,interp=None,needed=None):
            elf[p]={"sha256":files[p]["sha256"],"machine":"EM_X86_64","soname":soname,
                "interpreter":interp,"needed":needed or {}}
        node(loader,"ld-linux-x86-64.so.2")
        node(lib,"libpython"+abi+".so.1.0")
        node(resolved,interp=loader,needed={"libpython"+abi+".so.1.0":lib})
        roots=[resolved,lib]
        if not host:
            for m,libs in {"_ssl":["libssl.so.3","libcrypto.so.3"],"_sqlite3":["libsqlite3.so.0"],
                "_hashlib":["libcrypto.so.3"]}.items():
                p=put("usr/lib/python"+abi+"/lib-dynload/"+m+"."+soabi+".so")
                imports[m]=p
                needed={}
                for l in libs:
                    target=put("usr/lib/"+l)
                    node(target,l)
                    needed[l]=target
                node(p,needed=needed);roots.append(p)
        scripts={}
        for n in (("host-install","host-discover","host-discover-recovery","host-discover-supervisor")
                  if host else h.ENTRIES):
            p="usr/bin/"+n
            if p not in files: put(p,mode=0o755)
            scripts[n]={"interpreter":"/"+exe,"sha256":files[p]["sha256"]}
        return {"version":"3.15.0rc2" if host else "3.12.16","soabi":soabi,
            "executable":exe,"resolved_executable":resolved,"isolated":True,
            "sys_path":["/usr/lib/python"+abi,"/"+prefix.rstrip("/")],"imports":imports,
            "launchers":scripts,"elf_roots":roots,"elf":elf}
    controller=runtime(False); host=runtime(True); put(h.UNIT)
    stage_envelopes={}; raw_receipts={}
    def stage(n):
        if n in stage_envelopes: return h.commitment(stage_envelopes[n])
        edges={kind:{dep:stage(dep) for dep in deps} for kind,deps in graph[n].items()}
        raw_receipts[n]=("synthetic original stage receipt "+n).encode()
        matching=[w for w,s in h.STAGES.items() if s==n]
        row={"context":ctx,"producer":h.PRODUCER,"stage":n,
             "canonical_receipt_sha256":h.digest(raw_receipts[n]),
             "output_manifest_sha256":h.digest(n.encode()),"dependencies":edges,
             "wheel_sha256":wheels[matching[0]]["archive_sha256"] if matching else None,
             "status":"observed-package-receipt-no-activation"}
        stage_envelopes[n]=sign("package",row)
        return h.commitment(stage_envelopes[n])
    stage_hashes={n:stage(n) for n in graph}
    for n,w in wheels.items(): w["stage_receipt_sha256"]=stage_hashes[h.STAGES[n]]
    selection={"context":ctx,"producer":h.PRODUCER,"controller_sources":{
        n:{k:v[k] for k in ("revision","archive_sha256")} for n,v in h.CONTROLLERS.items()},
        **{k:pins[k] for k in ("corrected_predecessor","compiler_receipt_sha256","compiler_project_id","compiler_operation_id")},
        "stage_graph":graph,"status":"selected-input-no-activation"}
    installed={"context":ctx,"producer_observation":observation,"files":files,"wheels":wheels,
        "controller_runtime":controller,"host_runtime":host,"stage_receipts":stage_hashes,"status":"observed-no-activation"}
    mount={"context":ctx,"root_read_only":True,"state_mount_verified":True,
        "applications_mount_verified":True,"state_mode":0o755,"state_uid":0,"state_gid":0,
        "private_state_mode":0o700,"root_control_unit_sha256":files[h.UNIT]["sha256"],
        "root_control_enabled":False,"status":"protected-kernel-observation"}
    bundle={"schema":h.SCHEMA,"authority":dict(h.AUTHORITY),
            "selection":sign("selection",selection),"installed":sign("installed",installed),
            "mount":sign("mount",mount)}
    def reseal():
        claim={"context":ctx,"producer":h.PRODUCER,
            **{r+"_sha256":h.commitment(bundle[r]) for r in ("selection","installed","mount")},
            "wheel_archives":{n:w["archive_sha256"] for n,w in wheels.items()},
            "stage_receipts":stage_hashes,"status":"observed-no-activation"}
        bundle["installer"]=sign("installer",claim)
        pins["installer_receipt_sha256"]=h.commitment(bundle["installer"])
    reseal()
    args={"wheel_archives":archives,"installed_records":records,
          "package_receipts":stage_envelopes,"canonical_package_receipts":raw_receipts}
    return bundle,pins,args,sign,reseal

def test_successor_accepts_only_consistency(candidate):
    b,p,a,_,_=candidate
    result=h.verify(b,p,**a)
    assert result["handoff"]=="TWO_WHEEL_SIGNED_EVIDENCE_CONSISTENT_SOURCE_ONLY"
    assert all(result[k] is False for k in h.AUTHORITY)

@pytest.mark.parametrize("case",["wheel","record","dependency","stage","raw-stage","signature","pin","legacy","shared-key","alias"])
def test_unbound_evidence_denied(candidate,case):
    b,p,a,_,_=candidate
    if case=="wheel": a["wheel_archives"]["root-control"]+=b"extra"
    elif case=="record": a["installed_records"]["box-control"]+=b"extra"
    elif case=="dependency": del a["wheel_archives"]["dbus-next"]
    elif case=="stage": del a["package_receipts"]["root-control-final"]
    elif case=="raw-stage": a["canonical_package_receipts"]["root-control-final"]+=b"extra"
    elif case=="signature": b["installer"]["signature"]="bad"
    elif case=="pin": p["installer_receipt_sha256"]="9"*64
    elif case=="legacy": b["schema"]="zog-host-install-resident-b-native-handoff-v1"
    elif case=="shared-key": p["keys"]["mount"]=p["keys"]["installer"]
    elif case=="alias": p["context"]["applications_devid"]=p["context"]["state_devid"]
    with pytest.raises(h.HandoffDenied): h.verify(b,p,**a)

@pytest.mark.parametrize("case",["wrong-python","import","loader","shadow","owner","record-map","foreign-host","unit","stage-graph"])
def test_even_resigned_inconsistent_evidence_denied(candidate,case):
    b,p,a,sign,reseal=candidate
    role="installed"
    claim=copy.deepcopy(b[role]["claim"])
    if case=="wrong-python": claim["controller_runtime"]["version"]="3.15.0rc2"
    elif case=="import": claim["controller_runtime"]["imports"]["zog.root_control.daemon"]=h.PREFIX+"zog/box_control/cli.py"
    elif case=="loader": del claim["controller_runtime"]["elf"]["usr/lib/ld-linux-x86-64.so.2"]
    elif case=="shadow": claim["files"][h.PREFIX+"zog/root_control/extra.py"]={"sha256":"a"*64,"size":1,"mode":0o644,"uid":0,"gid":0}
    elif case=="owner": claim["files"][h.PREFIX+"zog/root_control/daemon.py"]["uid"]=999
    elif case=="record-map": claim["producer_observation"]["installed_member_owners"][h.PREFIX+"zog/root_control/daemon.py"]="box-control"
    elif case=="foreign-host": claim["context"]["host_id"]=str(uuid.uuid4())
    elif case=="unit":
        role="mount";claim=copy.deepcopy(b[role]["claim"]);claim["root_control_enabled"]=True
    elif case=="stage-graph":
        role="selection";claim=copy.deepcopy(b[role]["claim"]);claim["stage_graph"]["root-control-final"]["runtime"]=[]
    b[role]=sign(role,claim);reseal()
    with pytest.raises(h.HandoffDenied): h.verify(b,p,**a)
