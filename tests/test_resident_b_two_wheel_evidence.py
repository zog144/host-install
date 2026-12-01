"""Synthetic signed successor; exact producer source paths, no native authority."""
import base64
import copy
import csv
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import uuid
import zipfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from zog.host_install import resident_b_two_wheel_evidence as h
from zog.host_install import resident_b_stage_binding as binding
from zog.host_install import resident_b_setuptools_hook as setup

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
        extensions={"_ssl":["libssl.so.3","libcrypto.so.3"],"_sqlite3":["libsqlite3.so.0"],
                    "_hashlib":["libcrypto.so.3"]}
        if host: extensions["cryptography.hazmat.bindings._rust"]=["libcrypto.so.3"]
        for m,libs in extensions.items():
            p=put(prefix+"cryptography/hazmat/bindings/_rust.abi3.so" if m.startswith("cryptography") else
                  "usr/lib/python"+abi+"/lib-dynload/"+m+"."+soabi+".so")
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
            "sys_path":["/usr/lib/python"+abi,"/usr/lib/python"+abi+"/lib-dynload","/"+prefix.rstrip("/")],"imports":imports,
            "launchers":scripts,"elf_roots":roots,"elf":elf}
    controller=runtime(False); host=runtime(True); put(h.UNIT)
    selected_setup=os.environ.get("ZOG_RESIDENT_B_SETUPTOOLS")
    if not selected_setup:
        if os.environ.get("REQUIRE_RESIDENT_AGGREGATE_SOURCES")=="1":
            pytest.fail("dedicated successor gate requires actual selected setuptools wheel")
        pytest.skip("selected setuptools wheel exercised in dedicated gate")
    setup_root=Path(selected_setup)
    setup_site=Path((setup_root/"site-path.txt").read_text())
    setup_raw=(setup_root/"setuptools-82.0.1-py3-none-any.whl").read_bytes()
    setup_record=(setup_site/setup.RECORD).read_bytes()
    setup_owners=set()
    for p in setup_site.rglob("*"):
        if p.is_file():
            member=h.PREFIX+p.relative_to(setup_site).as_posix()
            put(member,p.read_bytes(),p.stat().st_mode&0o777)
            setup_owners.add(member)
    controller["setuptools_startup"]=json.loads((setup_root/"startup.json").read_text())
    setup_claim={"archive_sha256":h.digest(setup_raw),"record_sha256":h.digest(setup_record),
                 "record_members":len(setup_owners)}
    # Construct a strictly synthetic canonical generation. The independent
    # producer bridge is modelled here; no real Build Record store is present.
    runtime_stages=binding.closure(graph,binding.ROOT_STAGES,runtime_only=True)
    all_outputs={n:[] for n in graph}
    owners={}
    for n in h.VERSIONS:
        dist=n.replace("-","_")+"-"+h.VERSIONS[n]+".dist-info/RECORD"
        for p in h._record(records[n],dist,installed=True,script=n if n in h.ENTRIES else None):
            owners[p]=n
    for p,v in files.items():
        if p in setup_owners: stage=setup.STAGE
        elif p in owners: stage=h.STAGES[owners[p]]
        elif p.startswith(h.HOST_PREFIX+"cryptography/"):stage="python-cryptography-final"
        elif p.startswith(h.HOST_PREFIX+"zog/host_install/") or p=="usr/bin/host-install":stage="host-install-final"
        elif p.startswith(h.HOST_PREFIX+"zog/host_identify/"):stage="host-identify-final"
        elif p.startswith(h.HOST_PREFIX+"zog/host_discover/") or p.startswith("usr/bin/host-discover"):stage="host-discover-final"
        elif p.startswith("usr/lib/python3.12/") or p in ("usr/bin/python3.12","usr/lib/libpython3.12.so.1.0"):stage="python-resident312-final"
        elif p==h.UNIT:stage="root-control-final"
        elif p.startswith("usr/lib/libcrypto") or p.startswith("usr/lib/libssl"):stage="openssl-final"
        elif p.startswith("usr/lib/libsqlite"):stage="sqlite-final"
        else:stage="python-final"
        all_outputs[stage].append({"path":p,"kind":"file","mode":v["mode"],"sha256":v["sha256"]})
    all_outputs["python-final"].append({"path":"usr/bin/python3","kind":"symlink","mode":0o777,"target":"python3.15"})
    for n in graph:
        if not all_outputs[n]:
            path="usr/share/synthetic/"+n
            if n in runtime_stages:
                put(path)
                raw=files[path]
                all_outputs[n].append({"path":path,"kind":"file","mode":raw["mode"],"sha256":raw["sha256"]})
            else:all_outputs[n].append({"path":path,"kind":"file","mode":0o644,"sha256":h.digest(n.encode())})
    from zog.host_install.resident_b_two_wheel_pins import CANONICAL_SOURCE_MAP, RECIPE_FINGERPRINTS
    selected_map=os.environ.get("ZOG_RESIDENT_B_CANONICAL_MAP")
    assert selected_map, "actual materialized canonical fingerprint map required"
    assert json.loads(Path(selected_map).read_bytes())==CANONICAL_SOURCE_MAP
    recipe_ids=dict(RECIPE_FINGERPRINTS)
    assert set(recipe_ids)==set(graph)
    receipts={}
    def original(n):
        if n in receipts:return receipts[n]
        deps=binding.closure(graph,graph[n]["build"]+graph[n]["runtime"],runtime_only=True)
        inputs={"package":recipe_ids[n],"dependencies":{d:original(d)["identity"] for d in deps}}
        outputs=sorted(all_outputs[n],key=lambda r:r["path"])
        result={"inputs":inputs,"outputs":outputs,"integration":{},
                "identity":h.commitment({"inputs":inputs,"outputs":outputs}),
                "provenance":{r:"sha256:"+h.digest((r+" "+n).encode()) for r in ("output","result")}}
        receipts[n]=result
        return result
    for n in graph:original(n)
    generation_project=guid(); generation_host=guid()
    manifest={"kind":"image","inputs":{"recipes":recipe_ids,"targets":list(binding.ROOT_STAGES),
              "provenance":{"host_id":generation_host,"project_id":generation_project}},
              "packages":{n:receipts[n] for n in runtime_stages},
              "outputs":sorted([row for n in runtime_stages for row in all_outputs[n]],key=lambda r:r["path"]),
              "build_record":{"record":"sha256:"+h.digest(b"synthetic generation record")}}
    manifest_raw=h.canonical(manifest)
    ctx.update(generation_id=h.commitment(manifest["inputs"]),rootfs_manifest_sha256=h.digest(manifest_raw))
    pins.update(generation_record=manifest["build_record"]["record"],generation_project_id=generation_project,
                generation_host_id=generation_host,native_admission={
                    "compiler":{"generation_id":binding.COMPILER_GENERATION,
                        "receipt_sha256":pins["compiler_receipt_sha256"],"host_id":guid(),
                        "project_id":pins["compiler_project_id"],"operation_id":pins["compiler_operation_id"],
                        "operation_evidence_sha256":"e"*64},
                    "predecessor":{"generation":pins["corrected_predecessor"],"generation_record":"sha256:"+"9"*64,
                        "source_revision":"a"*40,"manifest_sha256":"1"*64,
                        "archive_sha256":"2"*64,"package_receipts_sha256":"3"*64}})
    raw_receipts={n:h.canonical(v) for n,v in receipts.items()}
    bridge_stages={}
    for n,row in receipts.items():
        deps=binding.closure(graph,graph[n]["build"]+graph[n]["runtime"],runtime_only=True)
        bridge_stages[n]={"membership":"installed-runtime" if n in runtime_stages else "reachable-build-only",
            "canonical_receipt_sha256":h.digest(raw_receipts[n]),"output_manifest_sha256":h.commitment(row["outputs"]),
            "recipe_fingerprint":recipe_ids[n],"package_identity":row["identity"],"provenance":row["provenance"],
            "dependencies":{d:{"identity":receipts[d]["identity"],"provenance":receipts[d]["provenance"]} for d in deps}}
    bridge={"schema":binding.BRIDGE_SCHEMA,"generation_id":ctx["generation_id"],
            "rootfs_manifest_sha256":ctx["rootfs_manifest_sha256"],"generation_record":pins["generation_record"],
            "generation_project_id":generation_project,"generation_host_id":generation_host,"stage_count":29,
            "stages":bridge_stages,"generation_accepted":False,"installation_accepted":False,
            "native_build_permitted":False,"service_activation_permitted":False}
    pins["bridge_sha256"]=h.commitment(bridge)
    stage_envelopes={}
    def stage(n):
        if n in stage_envelopes:return h.commitment(stage_envelopes[n])
        edges={kind:{dep:stage(dep) for dep in deps} for kind,deps in graph[n].items()}
        matching=[w for w,s in h.STAGES.items() if s==n]
        row={"context":ctx,"producer":h.PRODUCER,"stage":n,
             "canonical_receipt_sha256":bridge_stages[n]["canonical_receipt_sha256"],
             "output_manifest_sha256":bridge_stages[n]["output_manifest_sha256"],"dependencies":edges,
             "wheel_sha256":wheels[matching[0]]["archive_sha256"] if matching else (
                 setup_claim["archive_sha256"] if n==setup.STAGE else None),
             "bridge_sha256":pins["bridge_sha256"],"canonical_stage":bridge_stages[n],
             "status":"observed-package-receipt-no-activation"}
        stage_envelopes[n]=sign("package",row)
        return h.commitment(stage_envelopes[n])
    stage_hashes={n:stage(n) for n in graph}
    for n,w in wheels.items(): w["stage_receipt_sha256"]=stage_hashes[h.STAGES[n]]
    setup_claim["stage_receipt_sha256"]=stage_hashes[setup.STAGE]
    selection={"context":ctx,"producer":h.PRODUCER,"controller_sources":{
        n:{k:v[k] for k in ("revision","archive_sha256")} for n,v in h.CONTROLLERS.items()},
        **{k:pins[k] for k in ("corrected_predecessor","compiler_receipt_sha256","compiler_project_id","compiler_operation_id",
           "native_admission","bridge_sha256","generation_record","generation_project_id","generation_host_id")},
        "stage_graph":graph,"status":"selected-input-no-activation"}
    installed={"context":ctx,"producer_observation":observation,"files":files,"wheels":wheels,
        "controller_runtime":controller,"host_runtime":host,"stage_receipts":stage_hashes,
        "setuptools":setup_claim,"status":"observed-no-activation"}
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
            "stage_receipts":stage_hashes,"bridge_sha256":pins["bridge_sha256"],
            "setuptools_archive_sha256":setup_claim["archive_sha256"],"status":"observed-no-activation"}
        bundle["installer"]=sign("installer",claim)
        pins["installer_receipt_sha256"]=h.commitment(bundle["installer"])
    reseal()
    args={"wheel_archives":archives,"installed_records":records,
          "package_receipts":stage_envelopes,"canonical_package_receipts":raw_receipts,
          "canonical_manifest":manifest_raw,"canonical_bridge":bridge,
          "setuptools_archive":setup_raw,"setuptools_record":setup_record}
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

@pytest.mark.parametrize("case",["wrong-python","import","loader","shadow","owner","record-map","foreign-host","unit","stage-graph",
    "dbus-shadow","zog-sibling","extension-shadow","stdlib-shadow","pth","zip-shadow","host-rust","host-rust-file","host-rust-edge","host-ssl","native-root","import-path-order","compiler","foreign-generation-record","foreign-producer"])
def test_even_resigned_inconsistent_evidence_denied(candidate,case):
    b,p,a,sign,reseal=candidate
    role="installed"
    claim=copy.deepcopy(b[role]["claim"])
    if case=="wrong-python": claim["controller_runtime"]["version"]="3.15.0rc2"
    elif case=="import": claim["controller_runtime"]["imports"]["zog.root_control.daemon"]=h.PREFIX+"zog/box_control/cli.py"
    elif case=="loader": del claim["controller_runtime"]["elf"]["usr/lib/ld-linux-x86-64.so.2"]
    elif case=="shadow": claim["files"][h.PREFIX+"zog/root_control/extra.py"]={"sha256":"a"*64,"size":1,"mode":0o644,"uid":0,"gid":0}
    elif case in ("dbus-shadow","zog-sibling","extension-shadow","stdlib-shadow","pth","zip-shadow"):
        path={"dbus-shadow":h.PREFIX+"dbus_next.py","zog-sibling":h.PREFIX+"zog/image_build.py",
              "extension-shadow":h.PREFIX+"zog/root_control.cpython-312-x86_64-linux-gnu.so",
              "stdlib-shadow":"usr/lib/python3.12/zog/root_control.py","pth":h.PREFIX+"foreign.pth",
              "zip-shadow":"usr/lib/python312.zip"}[case]
        claim["files"][path]={"sha256":"a"*64,"size":1,"mode":0o644,"uid":0,"gid":0}
    elif case=="host-rust":del claim["host_runtime"]["imports"]["cryptography.hazmat.bindings._rust"]
    elif case=="host-rust-file":del claim["files"][claim["host_runtime"]["imports"]["cryptography.hazmat.bindings._rust"]]
    elif case=="import-path-order":claim["controller_runtime"]["sys_path"].reverse()
    elif case=="host-rust-edge":
        rt=claim["host_runtime"];rt["elf"][rt["imports"]["cryptography.hazmat.bindings._rust"]]["needed"]={}
    elif case=="host-ssl":del claim["host_runtime"]["imports"]["_ssl"]
    elif case=="native-root":
        rt=claim["host_runtime"];rt["elf_roots"].remove(rt["imports"]["_hashlib"])
    elif case in ("compiler","foreign-generation-record","foreign-producer"):
        role="selection";claim=copy.deepcopy(b[role]["claim"])
        if case=="compiler":claim["native_admission"]["compiler"]["operation_id"]=str(uuid.uuid4())
        elif case=="foreign-generation-record":claim["generation_record"]="sha256:"+"e"*64
        else:claim["generation_host_id"]=str(uuid.uuid4())
    elif case=="owner": claim["files"][h.PREFIX+"zog/root_control/daemon.py"]["uid"]=999
    elif case=="record-map": claim["producer_observation"]["installed_member_owners"][h.PREFIX+"zog/root_control/daemon.py"]="box-control"
    elif case=="foreign-host": claim["context"]["host_id"]=str(uuid.uuid4())
    elif case=="unit":
        role="mount";claim=copy.deepcopy(b[role]["claim"]);claim["root_control_enabled"]=True
    elif case=="stage-graph":
        role="selection";claim=copy.deepcopy(b[role]["claim"]);claim["stage_graph"]["root-control-final"]["runtime"]=[]
    b[role]=sign(role,claim);reseal()
    with pytest.raises(h.HandoffDenied): h.verify(b,p,**a)


@pytest.mark.parametrize("change",["manifest","bridge","stage","recipe","output","runtime","dependency"])
def test_independent_bridge_denies_resigned_or_replaced_stage(candidate,change):
    b,p,a,sign,reseal=candidate
    if change=="manifest":
        manifest=json.loads(a["canonical_manifest"])
        manifest["build_record"]["record"]="sha256:"+"f"*64
        a["canonical_manifest"]=h.canonical(manifest)
    elif change=="bridge":a["canonical_bridge"]["generation_host_id"]=str(uuid.uuid4())
    else:
        stage="root-control-final"
        claim=copy.deepcopy(a["package_receipts"][stage]["claim"])
        row=claim["canonical_stage"]
        if change=="stage":row["provenance"]["output"]="sha256:"+"f"*64
        elif change=="recipe":row["recipe_fingerprint"]="f"*64
        elif change=="output":row["output_manifest_sha256"]="f"*64
        elif change=="runtime":row["membership"]="reachable-build-only"
        elif change=="dependency":row["dependencies"]={}
        a["package_receipts"][stage]=sign("package",claim)
        # Reseal installed and installer commitments without touching the
        # independently pinned producer bridge or manifest.
        selected=h.commitment(a["package_receipts"][stage])
        installed=b["installed"]["claim"]
        installed["stage_receipts"][stage]=selected
        installed["wheels"]["root-control"]["stage_receipt_sha256"]=selected
        b["installed"]=sign("installed",installed)
        receipt=b["installer"]["claim"]
        receipt["stage_receipts"][stage]=selected
        receipt["installed_sha256"]=h.commitment(b["installed"])
        b["installer"]=sign("installer",receipt)
        p["installer_receipt_sha256"]=h.commitment(b["installer"])
    with pytest.raises(h.HandoffDenied):h.verify(b,p,**a)


def test_exact_four_wheel_runner_artifact():
    from zog.host_install import resident_b_runner_artifact as runner
    selected=os.environ.get("ZOG_RESIDENT_B_ARTIFACT")
    if not selected:
        if os.environ.get("REQUIRE_RESIDENT_B_ARTIFACT")=="1":
            pytest.fail("exact runner artifact required")
        pytest.skip("retained artifact exercised in dedicated short-retention lane")
    raw=Path(selected).read_bytes()
    out=runner.audit(raw)
    assert out["status"]=="RUNNER_ONLY_NOT_NATIVE"
    assert out["installed_member_count"]==227
    assert all(out[k] is False for k in h.AUTHORITY)
    with pytest.raises(h.HandoffDenied):runner.audit(raw+b"foreign")


@pytest.mark.parametrize("case",["hook-mode","hook-hash","shim-hash","shim-shadow","foreign-pth",
                                  "host-hook","startup-meta","startup-env","startup-origin","archive","record","stage"])
def test_setuptools_hook_is_exact_and_stage_bound(candidate,case):
    b,p,a,sign,reseal=candidate
    claim=copy.deepcopy(b["installed"]["claim"])
    if case=="hook-mode":claim["files"][setup.HOOK]["mode"]=0o755
    elif case=="hook-hash":claim["files"][setup.HOOK]["sha256"]="a"*64
    elif case=="shim-hash":claim["files"][h.PREFIX+"_distutils_hack/__init__.py"]["sha256"]="a"*64
    elif case in ("shim-shadow","foreign-pth","host-hook"):
        path={"shim-shadow":"usr/lib/python3.12/_distutils_hack.py",
              "foreign-pth":h.PREFIX+"other.pth","host-hook":h.HOST_PREFIX+"distutils-precedence.pth"}[case]
        claim["files"][path]={"sha256":"a"*64,"size":1,"mode":0o644,"uid":0,"gid":0}
    elif case=="startup-meta":claim["controller_runtime"]["setuptools_startup"]["meta_path"].append(["foreign","Finder"])
    elif case=="startup-env":claim["controller_runtime"]["setuptools_startup"]["setuptools_use_distutils"]="stdlib"
    elif case=="startup-origin":claim["controller_runtime"]["setuptools_startup"]["shim_origin"]="usr/lib/python3.12/_distutils_hack.py"
    elif case=="archive":a["setuptools_archive"]+=b"foreign"
    elif case=="record":a["setuptools_record"]+=b"foreign"
    elif case=="stage":claim["setuptools"]["stage_receipt_sha256"]="f"*64
    b["installed"]=sign("installed",claim);reseal()
    with pytest.raises(h.HandoffDenied):h.verify(b,p,**a)


def test_exact_earlier_four_runner_archives_refused():
    selected=os.environ.get("ZOG_RESIDENT_B_EARLIER_ARTIFACT")
    if not selected:
        if os.environ.get("REQUIRE_RESIDENT_B_ARTIFACT")=="1":
            pytest.fail("exact earlier artifact required")
        pytest.skip("earlier artifact exercised in dedicated short-retention lane")
    raw=Path(selected).read_bytes()
    assert h.digest(raw)==h.EARLIER_RUNNER_ARTIFACT_SHA
    with zipfile.ZipFile(io.BytesIO(raw)) as artifact:
        for name,expected in h.EARLIER_RUNNER_WHEELS.items():
            version=h.VERSIONS[name]
            basename=name.replace("-","_")+"-"+version+"-py3-none-any.whl"
            archive=artifact.read(basename)
            record=artifact.read(name+".installed.RECORD")
            assert h.digest(archive)==expected
            claim=dict(archive_sha256=expected,record_sha256=h.digest(record),
                       metadata_sha256="a"*64,record_members=0,stage_receipt_sha256="b"*64)
            with pytest.raises(h.HandoffDenied,match="known CI/surrogate wheel archive"):
                h._wheel(name,archive,record,claim,{})


@pytest.mark.parametrize("damage",["hook","shim","extra-pth","bytecode","wrong-owner","mode","unrecorded",
                                    "startup-env","startup-meta"])
def test_actual_setuptools_policy_rejects_consistently_rehashed_inputs(candidate,damage):
    b,p,a,_,_=candidate
    installed=b["installed"]["claim"]
    files=copy.deepcopy(installed["files"])
    claim=copy.deepcopy(installed["setuptools"])
    startup=copy.deepcopy(installed["controller_runtime"]["setuptools_startup"])
    raw=a["setuptools_archive"];rec=a["setuptools_record"]
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        payload={n:z.read(n) for n in z.namelist() if n!=setup.RECORD}
    owners={h.PREFIX+n:setup.STAGE for n in (*payload,setup.RECORD)}
    assert setup.verify_setuptools(raw,rec,claim,files,owners,startup)==set(owners)
    if damage in ("hook","shim","extra-pth","bytecode"):
        name={"hook":"distutils-precedence.pth","shim":"_distutils_hack/__init__.py",
              "extra-pth":"foreign.pth","bytecode":"_distutils_hack/__pycache__/__init__.cpython-312.pyc"}[damage]
        payload[name]=b"# replacement bytes\n"
        arc=io.BytesIO()
        with zipfile.ZipFile(arc,"w") as z:
            for n,data in payload.items():z.writestr(n,data)
            z.writestr(setup.RECORD,record(payload,setup.RECORD))
        raw=arc.getvalue();rec=record(payload,setup.RECORD)
        for n,data in {**payload,setup.RECORD:rec}.items():
            path=h.PREFIX+n
            files[path]={"sha256":h.digest(data),"size":len(data),"mode":0o644,"uid":0,"gid":0}
            owners[path]=setup.STAGE
        claim.update(archive_sha256=h.digest(raw),record_sha256=h.digest(rec),record_members=len(owners))
    elif damage=="wrong-owner":owners[setup.HOOK]="python-resident312-final"
    elif damage=="mode":files[setup.HOOK]["mode"]=0o755
    elif damage=="unrecorded":
        owners[h.PREFIX+"setuptools/foreign.py"]=setup.STAGE
    elif damage=="startup-env":startup["setuptools_use_distutils"]="stdlib"
    elif damage=="startup-meta":startup["meta_path"].append(["other","Finder"])
    with pytest.raises(h.HandoffDenied):setup.verify_setuptools(raw,rec,claim,files,owners,startup)


@pytest.mark.parametrize("path",["usr/lib/python3.12/_distutils_hack.py",
    h.PREFIX+"_distutils_hack.cpython-312-x86_64-linux-gnu.so",
    h.PREFIX+"_distutils_hack/__pycache__/__init__.cpython-312.pyc",
    h.PREFIX+"setuptools.py",h.PREFIX+"distutils.py",
    h.HOST_PREFIX+"distutils-precedence.pth",h.PREFIX+"other.pth"])
def test_import_inventory_only_allows_verified_setuptools_members(path):
    row={"sha256":"a"*64,"size":1,"mode":0o644,"uid":0,"gid":0}
    files={setup.HOOK:row,path:row}
    with pytest.raises(h.HandoffDenied):h._import_inventory(files,{}, {setup.HOOK})
    with pytest.raises(h.HandoffDenied):h._import_inventory({setup.HOOK:row},{})


@pytest.mark.parametrize("abi",["312","313"])
def test_exact_producer_setuptools_artifact(abi):
    from zog.host_install import resident_b_runner_artifact as runner
    selected=os.environ.get("ZOG_RESIDENT_B_SETUPTOOLS_ARTIFACT_"+abi)
    if not selected:
        if os.environ.get("REQUIRE_RESIDENT_B_ARTIFACT")=="1":
            pytest.fail("exact corrected producer setuptools artifact required")
        pytest.skip("actual producer ZIP exercised in dedicated short-retention lane")
    raw=Path(selected).read_bytes()
    out=runner.audit_setuptools(raw)
    assert out["status"]=="RUNNER_ONLY_NOT_NATIVE"
    assert out["runner_python"]==("3.12" if abi=="312" else "3.13")
    assert out["installed_member_count"]==439 and out["vendored_member_count"]==180
    assert out["bytecode_count"]==0 and all(out[k] is False for k in h.AUTHORITY)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        with pytest.raises(h.HandoffDenied,match="known CI/reference setuptools"):
            setup.reject_runner_archive(z.read("setuptools-82.0.1-py3-none-any.whl"))
    with pytest.raises(h.HandoffDenied):
        runner.audit_setuptools(raw+b"foreign")


def test_previous_runner_refusals_retained():
    assert set(h.PREVIOUS_RUNNER_WHEELS.values())<=h.REJECTED_WHEELS
    assert set(h.EARLIER_RUNNER_WHEELS.values())<=h.REJECTED_WHEELS
    assert len(h.REJECTED_WHEELS)==14
    assert len(setup.REJECTED_RUNNER_ARCHIVES)==5


def test_canonical_source_selection_is_complete():
    from zog.host_install.resident_b_two_wheel_pins import CANONICAL_SOURCE_MAP, RECIPE_FINGERPRINTS
    assert CANONICAL_SOURCE_MAP["producer_revision"]==h.PRODUCER
    assert len(RECIPE_FINGERPRINTS)==29
    assert sum(r["membership"]=="installed-runtime" for r in CANONICAL_SOURCE_MAP["stages"].values())==26
    assert sum(r["license_status"]=="unresolved" for r in CANONICAL_SOURCE_MAP["stages"].values())==10
    assert not any(CANONICAL_SOURCE_MAP[k] for k in ("native_build_permitted","installation_accepted","redistribution_authorized"))
