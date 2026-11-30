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
