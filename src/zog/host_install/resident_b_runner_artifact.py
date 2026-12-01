"""Read exact short-lived CI artifact without executing or normalizing wheels."""
import io
import json
import zipfile
from . import resident_b_two_wheel_evidence as h

RUNNER_COUNTS={"box-control":62,"root-control":36,"image-build":99,"dbus-next":30}

def audit(raw):
    """Use the same wheel/RECORD checks with runner-only byte templates.

    Reconstruct the wheel-member byte inventory from the actual retained
    archives and unmodified installed RECORDs/launchers. Physical modes
    and uid/gid were not recorded for every installed member by this CI
    artifact. Modes for this predicate are source/wheel expectations, not
    physical target ownership. No signed handoff is constructed.
    """
    h.need(type(raw) is bytes and h.digest(raw)==h.RUNNER_ARTIFACT_SHA,
           "wrong retained runner artifact")
    with zipfile.ZipFile(io.BytesIO(raw)) as bundle:
        expected={"observation.json"}
        for n,v in h.VERSIONS.items():
            expected.update({n.replace("-","_")+"-"+v+"-py3-none-any.whl",n+".installed.RECORD"})
            if n in h.ENTRIES: expected.add(n+".runner-launcher")
        h.need(len(bundle.infolist())==len(expected) and set(bundle.namelist())==expected,
               "unexpected runner artifact members")
        obs=json.loads(bundle.read("observation.json"))
        h.exact(obs,("schema","status","components","installed_member_owners",
                     "generation_accepted","installation_accepted"),"CI observation")
        h.need(obs["schema"]=="zog-resident-b-four-wheel-ci-observation-v1"
               and obs["status"]=="RUNNER_ONLY_NOT_NATIVE"
               and obs["generation_accepted"] is False and obs["installation_accepted"] is False,
               "elevated runner evidence")
        h.exact(obs["components"],h.VERSIONS,"CI components")
        owners={}
        files={}
        for n,v in h.VERSIONS.items():
            archive=bundle.read(n.replace("-","_")+"-"+v+"-py3-none-any.whl")
            record=bundle.read(n+".installed.RECORD")
            dist=n.replace("-","_")+"-"+v+".dist-info/"
            claim=obs["components"][n]
            h.exact(claim,("archive_sha256","record_sha256","record_members"),"CI wheel")
            h.need(claim["archive_sha256"]==h.RUNNER_WHEELS[n]
                   and claim["record_members"]==RUNNER_COUNTS[n],"wrong CI wheel identity/count")
            def put(path,data,mode):
                h.need(path not in files,"duplicate runner file ownership")
                files[path]={"sha256":h.digest(data),"size":len(data),"mode":mode,"uid":0,"gid":0}
            with zipfile.ZipFile(io.BytesIO(archive)) as wheel:
                for row in wheel.infolist():
                    if row.filename==dist+"RECORD":
                        put(h.PREFIX+row.filename,record,0o644)
                    else:
                        put(h.PREFIX+row.filename,wheel.read(row),0o644)
                metadata=wheel.read(dist+"METADATA")
            launcher=bundle.read(n+".runner-launcher") if n in h.ENTRIES else b""
            if n in h.ENTRIES:
                h.need(bundle.getinfo(n+".runner-launcher").external_attr>>16==0o100755,
                       "runner launcher archived mode differs")
                put("usr/bin/"+n,launcher,0o755)
            full={**claim,"metadata_sha256":h.digest(metadata),"stage_receipt_sha256":"0"*64}
            selected=h._wheel(n,archive,record,full,files,runner_launcher=launcher)
            for p in selected:
                h.need(p not in owners,"overlapping CI ownership")
                owners[p]=n
            # Do not mistake a successful runner-only readback for native.
            try:
                h._wheel(n,archive,record,full,files)
            except h.HandoffDenied:
                pass
            else:
                h.reject("known CI archive accepted by native wheel predicate")
        h.need(owners==obs["installed_member_owners"] and set(files)==set(owners)
               and len(owners)==sum(RUNNER_COUNTS.values()),"CI ownership observation differs")
        h._import_inventory(files,owners)
    return {"status":"RUNNER_ONLY_NOT_NATIVE","components":obs["components"],
            "installed_member_count":len(owners),"artifact_sha256":h.digest(raw),**h.AUTHORITY}


# Exact retained producer outputs; these are runner evidence, not native
# receipts. Even a byte-identical later native build needs an independent
# provenance disposition; do not silently relax this refusal.
SETUPTOOLS_ARTIFACTS = {
    "90079c35bdd233f31689793bf1b0b1dd746ead5a1a07c8632b21bb0a10e324f1": (
        15492635615, "3.12", "569ef9ba61315b202de74cc043eb09788d4da13f38c4b4e2fdaa78af15b26c7f"),
    "030e6f2e866bc7050165f59252cc9a78e5e57cef1550bcca6c5a75e29d8d81df": (
        15492725513, "3.13", "6e695d9ad14bbf3493ea70b9d99fe3b363b2bb57909812b0772fad217f3af5e0"),
}
SETUPTOOLS_RECORD_SHA = "14782ff34e329bcd342e8ca48fdf7a816291b0666297a5909968e82f5b13740d"
SETUPTOOLS_SOURCE_SHA = "7d872682c5d01cfde07da7bccc7b65469d3dca203318515ada1de5eda35efbf9"

def audit_setuptools(raw):
    """Run v4 shared byte predicate on actual producer wheel/RECORD/startup.

    Reconstructed ownership/modes are expectations, not observations of
    a native installed target. No signed installation claim is emitted.
    """
    from . import resident_b_setuptools_hook as setup
    h.need(type(raw) is bytes and 0<len(raw)<=32*1024*1024
           and h.digest(raw) in SETUPTOOLS_ARTIFACTS, "unknown setuptools runner artifact")
    aid,abi,wheel_sha=SETUPTOOLS_ARTIFACTS[h.digest(raw)]
    filename="setuptools-82.0.1-py3-none-any.whl"
    with zipfile.ZipFile(io.BytesIO(raw)) as bundle:
        h.need(len(bundle.infolist())==3 and set(bundle.namelist())==
               {filename,"installed.RECORD","observation.json"},"unexpected setuptools artifact members")
        archive=bundle.read(filename)
        record=bundle.read("installed.RECORD")
        obs=json.loads(bundle.read("observation.json"))
        h.exact(obs,("status","source_sha256","archive_sha256","record_sha256","record_members",
                     "vendored_members","bytecode_count","startup","native_generation_accepted",
                     "installation_accepted"),"setuptools runner observation")
        h.need(obs["status"]=="RUNNER_ONLY_NOT_NATIVE"
               and obs["source_sha256"]==SETUPTOOLS_SOURCE_SHA
               and obs["archive_sha256"]==h.digest(archive)==wheel_sha
               and obs["record_sha256"]==h.digest(record)==SETUPTOOLS_RECORD_SHA
               and type(obs["record_members"]) is int and obs["record_members"]==439
               and type(obs["vendored_members"]) is int and obs["vendored_members"]==180
               and type(obs["bytecode_count"]) is int and obs["bytecode_count"]==0
               and obs["native_generation_accepted"] is False
               and obs["installation_accepted"] is False,"foreign or elevated setuptools observation")
        files={}
        owners={}
        with zipfile.ZipFile(io.BytesIO(archive)) as wheel:
            h.need(sum(n.startswith("setuptools/_vendor/") for n in wheel.namelist())==180,
                   "vendored member inventory differs")
            for name in wheel.namelist():
                path=h.PREFIX+name
                h.need(path not in files,"duplicate runner setuptools member")
                data=record if name==setup.RECORD else wheel.read(name)
                files[path]={"sha256":h.digest(data),"size":len(data),"mode":0o644,"uid":0,"gid":0}
                owners[path]=setup.STAGE
        claim={k:obs[k] for k in ("archive_sha256","record_sha256","record_members")}
        claim["stage_receipt_sha256"]="0"*64
        verified=setup.verify_setuptools(archive,record,claim,files,owners,obs["startup"])
        h.need(verified==set(files) and len(verified)==439,"setuptools installed ownership differs")
        h._import_inventory(files,{},verified)
        try:
            setup.reject_runner_archive(archive)
        except h.HandoffDenied:
            pass
        else:
            h.reject("known setuptools runner bytes accepted by generation reader")
    return {"status":"RUNNER_ONLY_NOT_NATIVE","artifact_id":aid,"runner_python":abi,
            "producer":h.PRODUCER,"archive_sha256":wheel_sha,"record_sha256":SETUPTOOLS_RECORD_SHA,
            "installed_member_count":439,"vendored_member_count":180,"bytecode_count":0,
            "artifact_sha256":h.digest(raw),**h.AUTHORITY}
