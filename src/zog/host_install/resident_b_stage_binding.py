"""Consumer binding for the independently reopened producer canonical bridge.

The caller must obtain the bridge from the exact reviewed producer's observe()
and pins from protected selection. This is not a Build Record store reader or
a substitute for protected compiler/operation or physical destination evidence.
"""
import json
import re
from .resident_b_two_wheel_evidence import (need, exact, sha, ident, canonical,
    digest, commitment, safe, STAGES, PREFIX, HOST_PREFIX, PREVIOUS, OLD_REJECTED)

BRIDGE_SCHEMA="zog-resident-b-canonical-stage-reconciliation-v1"
ROOT_STAGES=(
    "python-final","python-cryptography-final","host-identify-final",
    "host-install-final","host-discover-final","python-resident312-final",
    "resident312-flit-core-final","resident312-installer-final","resident312-packaging-final",
    "resident312-wheel-final","resident312-setuptools-final","resident312-dbus-next-final",
    "resident312-image-build-final","box-control-final","root-control-final",
    "openssl-final","sqlite-final","ca-certificates-final","dbus-final","iproute2-final",
    "systemd-final")
COMPILER_GENERATION="3805294fc8ccd9589aa75d3a6c5cb9367b7baf84b6ce131a84adafed7d34f9dc"
STAGE_FIELDS=("membership","canonical_receipt_sha256","output_manifest_sha256",
              "recipe_fingerprint","package_identity","provenance","dependencies")


def ref(value):
    need(type(value) is str and value.startswith("sha256:"),"missing canonical Build Record reference")
    return sha(value[7:])


def identity_text(value):
    need(type(value) is str and 0<len(value)<=256 and value==value.strip(),
         "missing selected generation owner identity")


def admission(pins):
    """Independent native admission pins, not authorization or an operation reader."""
    value=pins["native_admission"]
    exact(value,("compiler","predecessor"),"native admission pins")
    compiler=value["compiler"]
    exact(compiler,("generation_id","receipt_sha256","host_id","project_id","operation_id",
                    "operation_evidence_sha256"),"original compiler pins")
    need(compiler["generation_id"]==COMPILER_GENERATION
         and compiler["receipt_sha256"]==pins["compiler_receipt_sha256"]
         and compiler["project_id"]==pins["compiler_project_id"]
         and compiler["operation_id"]==pins["compiler_operation_id"],
         "foreign original compiler or operation binding")
    identity_text(compiler["host_id"])
    sha(compiler["operation_evidence_sha256"])
    predecessor=value["predecessor"]
    exact(predecessor,("generation","generation_record","source_revision","manifest_sha256",
                       "archive_sha256","package_receipts_sha256"),"corrected Boot A pins")
    need(predecessor["generation"]==pins["corrected_predecessor"]
         and predecessor["generation"] not in (PREVIOUS,OLD_REJECTED,COMPILER_GENERATION,
                                                  pins["context"]["generation_id"]),
         "foreign corrected predecessor")
    ref(predecessor["generation_record"])
    need(type(predecessor["source_revision"]) is str and
         re.fullmatch("[0-9a-f]{40}",predecessor["source_revision"]) is not None,
         "missing corrected predecessor source revision")
    for key in ("manifest_sha256","archive_sha256","package_receipts_sha256"):sha(predecessor[key])
    ref(pins["generation_record"])
    identity_text(pins["generation_project_id"])
    identity_text(pins["generation_host_id"])
    sha(pins["bridge_sha256"])


def json_object(raw, *, canonical_required=False):
    need(type(raw) is bytes and 0<len(raw)<=64*1024*1024,"missing or oversized canonical bytes")
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"duplicate JSON member")
            out[k]=v
        return out
    def bad_constant(value):
        need(False,"nonfinite JSON constant")
    value=json.loads(raw,object_pairs_hook=unique,parse_constant=bad_constant)
    need(type(value) is dict and (not canonical_required or canonical(value)==raw),
         "noncanonical package receipt")
    return value


def rows(value):
    need(type(value) is list and bool(value),"empty canonical output inventory")
    out={}
    for row in value:
        need(type(row) is dict,"malformed canonical output row")
        p=safe(row["path"])
        need(p not in out and type(row["mode"]) is int and 0<=row["mode"]<=0o1777,
             "duplicate or invalid canonical output")
        kind=row["kind"]
        if kind=="file":
            exact(row,("path","mode","kind","sha256"),"canonical file")
            sha(row["sha256"])
        elif kind=="directory":
            exact(row,("path","mode","kind"),"canonical directory")
        elif kind=="symlink":
            exact(row,("path","mode","kind","target"),"canonical symlink")
            need(type(row["target"]) is str and bool(row["target"]),"invalid symlink target")
        else:
            need(False,"unsupported canonical output type")
        out[p]=row
    return out


def closure(graph, roots, *, runtime_only):
    found=set()
    visiting=set()
    def visit(n):
        need(n in graph and n not in visiting,"invalid selected graph")
        if n in found:return
        visiting.add(n)
        edges=graph[n]
        exact(edges,("build","runtime"),"selected stage edges")
        for v in edges.values():
            need(type(v) is list and len(v)==len(set(v)),"invalid selected dependencies")
        for child in edges["runtime"]+([] if runtime_only else edges["build"]):visit(child)
        visiting.remove(n);found.add(n)
    for n in roots:visit(n)
    return found


def reconcile(pins,bridge,manifest_raw,graph,receipt_bytes,files,ownership):
    """Compare original bytes with independent bridge and destination inventory.

    Generation producer owner, original compiler owner and installed Host
    are independent roles. No equality between them is inferred.
    """
    ctx=pins["context"]
    exact(bridge,("schema","generation_id","rootfs_manifest_sha256","generation_record",
                  "generation_project_id","generation_host_id","stage_count","stages",
                  "generation_accepted","installation_accepted","native_build_permitted",
                  "service_activation_permitted"),"canonical producer bridge")
    need(bridge["schema"]==BRIDGE_SCHEMA and type(bridge["stage_count"]) is int
         and bridge["stage_count"]==len(graph)==29 and commitment(bridge)==pins["bridge_sha256"]
         and all(bridge[k] is False for k in ("generation_accepted","installation_accepted",
             "native_build_permitted","service_activation_permitted"))
         and all(bridge[k]==pins[k] for k in ("generation_record","generation_project_id","generation_host_id"))
         and all(bridge[k]==ctx[k] for k in ("generation_id","rootfs_manifest_sha256")),
         "foreign or elevated producer bridge")
    # The source receipt is a separately pinned installer/selection
    # context field, not substituted for a generation record.
    exact(bridge["stages"],graph,"canonical stage set")
    exact(receipt_bytes,graph,"original stage bytes")
    manifest=json_object(manifest_raw)
    need(digest(manifest_raw)==ctx["rootfs_manifest_sha256"]
         and manifest["kind"]=="image" and commitment(manifest["inputs"])==ctx["generation_id"]
         and manifest["build_record"]["record"]==pins["generation_record"],
         "wrong canonical generation manifest or record")
    provenance=manifest["inputs"]["provenance"]
    need(provenance["project_id"]==pins["generation_project_id"] and
         provenance["host_id"]==pins["generation_host_id"],"wrong generation producer identity")
    targets=manifest["inputs"]["targets"]
    need(type(targets) is list and len(targets)==len(ROOT_STAGES)
         and set(targets)==set(ROOT_STAGES)
         and closure(graph,targets,runtime_only=False)==set(graph),
         "wrong canonical generation targets")
    runtime=closure(graph,targets,runtime_only=True)
    exact(manifest["packages"],runtime,"canonical runtime membership")
    from .resident_b_two_wheel_pins import RECIPE_FINGERPRINTS, CANONICAL_SOURCE_MAP
    exact(manifest["inputs"]["recipes"],graph,"canonical recipe fingerprints")
    need(manifest["inputs"]["recipes"]==RECIPE_FINGERPRINTS,
         "unselected canonical recipe fingerprint")
    need(runtime=={n for n,row in CANONICAL_SOURCE_MAP["stages"].items()
                   if row["membership"]=="installed-runtime"},
         "unselected canonical runtime membership")
    root=rows(manifest["outputs"])
    # All regular usr files must be observed, not just the selected modules.
    # This ties the signed installed byte map to the complete canonical import
    # namespace and prevents omitting an unexpected module from the observation.
    regular={p for p,r in root.items() if p.startswith("usr/") and r["kind"]=="file"}
    need(set(files)==regular,"incomplete or foreign installed generation file map")
    for p,f in files.items():
        need(f["sha256"]==root[p]["sha256"] and f["mode"]==root[p]["mode"],
             "installed byte inventory differs from canonical generation")
    for p,r in root.items():
        if r["kind"]=="symlink":
            need(not p.startswith(("usr/lib/python3.12/","usr/lib/python3.15/"))
                 and p not in ("usr","usr/lib","usr/bin","usr/lib/python3.12","usr/lib/python3.15",
                               "usr/lib/python312.zip","usr/lib/python315.zip"),
                 "unverified import-path alias")
    alias=root.get("usr/bin/python3")
    need(alias is not None and alias["kind"]=="symlink" and alias["target"]=="python3.15",
         "wrong canonical Host interpreter alias")
    receipts={n:json_object(raw,canonical_required=True) for n,raw in receipt_bytes.items()}
    output_ids=set();result_ids=set();stage_outputs={};runtime_file_owners={}
    for stage,receipt in receipts.items():
        observation=bridge["stages"][stage]
        exact(observation,STAGE_FIELDS,"canonical stage observation")
        membership="installed-runtime" if stage in runtime else "reachable-build-only"
        binding=receipt["provenance"]
        exact(binding,("output","result"),"canonical stage provenance")
        ref(binding["output"]);ref(binding["result"])
        need(binding["output"] not in output_ids and binding["result"] not in result_ids,
             "reused canonical output/result record")
        output_ids.add(binding["output"]);result_ids.add(binding["result"])
        deps=closure(graph,graph[stage]["build"]+graph[stage]["runtime"],runtime_only=True)
        identities={d:receipts[d]["identity"] for d in deps}
        dependencies={d:{"identity":receipts[d]["identity"],"provenance":receipts[d]["provenance"]}
                      for d in deps}
        need(receipt["inputs"]["dependencies"]==identities
             and receipt["identity"]==commitment({"inputs":receipt["inputs"],"outputs":receipt["outputs"]})
             and receipt["inputs"]["package"]==manifest["inputs"]["recipes"][stage]
             and observation=={"membership":membership,
                "canonical_receipt_sha256":digest(receipt_bytes[stage]),
                "output_manifest_sha256":commitment(receipt["outputs"]),
                "recipe_fingerprint":receipt["inputs"]["package"],
                "package_identity":receipt["identity"],"provenance":binding,
                "dependencies":dependencies},
             "foreign canonical stage recipe, output, receipt or dependency")
        sha(observation["recipe_fingerprint"])
        outputs=rows(receipt["outputs"])
        stage_outputs[stage]=outputs
        if stage in runtime:
            need(receipt==manifest["packages"][stage],"foreign installed package receipt")
            for p,r in outputs.items():
                if p=="usr/share/info/dir":
                    need(r["kind"]=="file" and root.get(p,{}).get("kind")=="file",
                         "missing verified composed Info index")
                else:
                    need(root.get(p)==r,"package inventory differs from canonical generation")
                    if r["kind"]=="file":
                        need(p not in runtime_file_owners,"overlapping canonical runtime file ownership")
                        runtime_file_owners[p]=stage
    for p,owner in ownership.items():
        stage=STAGES[owner]
        need(stage in runtime and p in stage_outputs[stage]
             and stage_outputs[stage][p]==root[p],"wheel member not in its canonical stage output")
    # Every selected import and native-extension byte belongs to the
    # intended package output (not a differently signed stage).
    host_stages={"zog/host_install/":"host-install-final",
                 "zog/host_identify/":"host-identify-final",
                 "zog/host_discover/":"host-discover-final",
                 "cryptography/":"python-cryptography-final"}
    for p in files:
        expected=None
        if p.startswith(HOST_PREFIX):
            rel=p[len(HOST_PREFIX):]
            for prefix,stage in host_stages.items():
                if rel.startswith(prefix):expected=stage
        for abi,stage in (("3.12","python-resident312-final"),("3.15","python-final")):
            if p.startswith("usr/lib/python"+abi+"/lib-dynload/") or p in (
                "usr/bin/python"+abi,"usr/lib/libpython"+abi+".so.1.0"):
                expected=stage
        if p=="usr/bin/host-install":expected="host-install-final"
        elif p in ("usr/bin/host-discover","usr/bin/host-discover-recovery","usr/bin/host-discover-supervisor"):
            expected="host-discover-final"
        elif p=="usr/lib/systemd/system/zog-root-control.service":expected="root-control-final"
        if expected is not None:
            need(expected in runtime and stage_outputs[expected].get(p)==root[p],
                 "selected runtime bytes not in canonical package output")
    return runtime_file_owners
