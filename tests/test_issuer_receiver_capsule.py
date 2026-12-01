"""Pre-import verifier exercises actual pinned receiver bytes in synthetic wheels.

No target interpreter/receiver code is executed. The synthetic dependency lock
is not a production dependency resolution or a selected runtime image.
"""
import base64
import csv
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

import pytest

TOOL = Path(__file__).resolve().parents[1] / "tools/verify_issuer_receiver_capsule.py"
spec = importlib.util.spec_from_file_location("capsule_verifier", TOOL)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason="root-owned capsule fixture")


def put(root, name, data, mode=0o644):
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)
    p.chmod(mode)
    return p


def rows(root):
    fd = v.open_absolute(str(root))
    try:
        return v.inventory(fd)
    finally:
        os.close(fd)


def build_wheel(root, name, modules, dependencies, *, corrupt_record=False, metadata_name=None):
    stem = name.replace("-", "_") + "-1.0.dist-info"
    files = dict(modules)
    requirements = [dep + ("==1.1.0" if dep == "jmespath" else "==1.0") for dep in dependencies]
    files[stem + "/METADATA"] = (
        "Metadata-Version: 2.1\nName: " + (metadata_name or name) + "\nVersion: 1.0\n"
        "Requires-Python: >=3.12\n" +
        "".join("Requires-Dist: " + x + "\n" for x in requirements) + "\n").encode()
    files[stem + "/WHEEL"] = b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    record = stem + "/RECORD"
    text = io.StringIO()
    writer = csv.writer(text, lineterminator="\n")
    for path, data in sorted(files.items()):
        h = base64.urlsafe_b64encode(bytes.fromhex(v.sha(data))).decode().rstrip("=")
        writer.writerow([path, "sha256=" + ("bad" if corrupt_record else h), len(data)])
    writer.writerow([record, "", ""])
    files[record] = text.getvalue().encode()
    archive = "wheelhouse/" + name.replace("-", "_") + "-1.0-py3-none-any.whl"
    (root / "wheelhouse").mkdir(exist_ok=True)
    with zipfile.ZipFile(root / archive, "w") as z:
        for path, data in files.items():
            z.writestr(path, data)
            put(root, v.SITE + "/" + path, data)
    evidence = put(root, "evidence/" + name + ".json",
                   v.canonical({"fixture_only": True, "component": name}))
    return {"distribution": name, "version": "1.0", "archive": archive,
            "sha256": v.sha((root / archive).read_bytes()),
            "requires_python": ">=3.12", "requires_dist": requirements,
            "active_dependencies": {n: ("1.1.0" if n == "jmespath" else "1.0") for n in dependencies},
            "build_evidence_sha256": v.sha(evidence.read_bytes())}


def fixture(root, *, bad_record=False, hook=False, missing_dep=False, relocate=False):
    checkout = Path(os.environ["ROOT_CONTROL_CROSS_HOST_SOURCE"])
    source = checkout / "src/zog/root_control"
    critical = {path: (source / Path(path).name).read_bytes() for path in v.CRITICAL}
    assert {p: v.sha(b) for p, b in critical.items()} == v.CRITICAL
    # Every fixture module is a trap; inspection must not import it.
    trap = b'raise RuntimeError("TARGET CODE MUST NOT EXECUTE")\n'
    put(root, v.INTERPRETER, b"#!/bin/sh\nexit 91\n", 0o755)
    put(root, v.STDLIB + "/encodings/__init__.py", trap)
    put(root, v.STDLIB + "/importlib/__init__.py", trap)
    (root / v.STDLIB / "lib-dynload").mkdir()
    wheels = []
    for name in v.SOURCE:
        mods = {"zog/" + name.replace("-", "_") + "/__init__.py": trap}
        if name == "root-control":
            mods.update(critical)
            if hook:
                mods["evil.pth"] = b"import os; raise RuntimeError('hook')\n"
        wheels.append(build_wheel(root, name, mods,
                                  ["synthetic-dep"] if name == "root-control" else [],
                                  corrupt_record=bad_record and name == "root-control"))
    if not missing_dep:
        wheels.append(build_wheel(root, "synthetic-dep", {"synthetic_dep.py":trap}, ["jmespath"] if relocate else []))
    if relocate:
        wheels.append(actual_jmespath(root))
    res = {"schema":"zog-issuer-receiver-reviewed-dependency-resolution-v1",
           "python":"3.12","platform":"linux-x86_64",
           "wheels": {w["distribution"]:{k:w[k] for k in (
               "version","sha256","requires_python","requires_dist","active_dependencies",
               "build_evidence_sha256")} for w in wheels}}
    record = put(root, "evidence/dependency-resolution.json", v.canonical(res))
    return {"schema":v.RELOCATION_SCHEMA if relocate else v.SCHEMA,
            **({"relocation_receipt_sha256":v.RELOCATION_RECEIPT_SHA} if relocate else {}),
            "source_revisions":v.SOURCE,
            "dependency_resolution_sha256":v.sha(record.read_bytes()),
            "interpreter":v.INTERPRETER,"import_paths":v.PATHS,
            "wheels":wheels,"files":rows(root)}


def verify(root, manifest):
    raw = v.canonical(manifest)
    return v.verify(str(root), raw, v.sha(raw))


def test_standalone_preimport_cli():
    with tempfile.TemporaryDirectory(prefix="zog-preimport-", dir="/root") as t:
        parent = Path(t)
        root = parent / "capsule"
        root.mkdir(mode=0o700)
        manifest = fixture(root)
        approval = put(parent, "approved.json", v.canonical(manifest), 0o600)
        # Independently trusted fixture interpreter; target fake interpreter
        # would exit 91 and target import traps would throw if executed.
        result = subprocess.run([sys.executable, "-I", "-S", "-B", str(TOOL),
                                 "--capsule",str(root),"--manifest",str(approval),
                                 "--approved-manifest-sha256",v.sha(approval.read_bytes())],
                                capture_output=True,text=True,timeout=30)
        assert result.returncode == 0, result.stderr
        out = json.loads(result.stdout)
        assert out["wheel_count"] == 5
        assert out["receiver_imported"] is False
        assert out["target_interpreter_executed"] is False
        assert out["production_activation_authorized"] is False
        assert out["allowed_import_paths"] == v.PATHS
        assert rows(root) == manifest["files"]


@pytest.mark.parametrize("damage", ["receiver", "interpreter", "stdlib",
    "extra", "record", "wheel", "manifest", "dependency-resolution",
    "rehashed-installed", "rehashed-bytecode", "symlink"])
def test_preimport_rejects_tampering_even_without_running_target(damage):
    with tempfile.TemporaryDirectory(prefix="zog-preimport-", dir="/root") as t:
        root = Path(t)
        m = fixture(root)
        if damage == "receiver" or damage == "rehashed-installed":
            p = root / v.SITE / next(iter(v.CRITICAL))
        elif damage == "interpreter":
            p = root / v.INTERPRETER
        elif damage == "stdlib":
            p = root / v.STDLIB / "encodings/__init__.py"
        elif damage == "record":
            p = root / v.SITE / "root_control-1.0.dist-info/RECORD"
        elif damage == "wheel":
            p = root / m["wheels"][0]["archive"]
        elif damage == "dependency-resolution":
            p = root / "evidence/dependency-resolution.json"
        elif damage == "extra":
            p = root / v.SITE / "unowned.py"
        elif damage == "rehashed-bytecode":
            p = root / v.STDLIB / "evil.pyc"
        elif damage == "symlink":
            (root / v.SITE / "outside").symlink_to("/etc/passwd")
            p = None
        else:
            raw = v.canonical(m)
            with pytest.raises(v.Hold, match="approved manifest"):
                v.verify(str(root), raw, "f"*64)
            return
        if p is not None:
            p.write_bytes(b"tampered")
        if damage.startswith("rehashed"):
            m["files"] = rows(root)
        with pytest.raises((v.Hold, OSError)):
            verify(root, m)


@pytest.mark.parametrize("mode", ["bad-record", "pth", "missing-dep"])
def test_rehashed_invalid_wheel_or_dependency_lock_still_holds(mode):
    with tempfile.TemporaryDirectory(prefix="zog-preimport-", dir="/root") as t:
        root = Path(t)
        m = fixture(root, bad_record=mode=="bad-record", hook=mode=="pth",
                    missing_dep=mode=="missing-dep")
        with pytest.raises(v.Hold):
            verify(root, m)


def actual_jmespath(root):
    from email.parser import BytesParser
    wheel_path = os.environ.get("ZOG_JMESPATH_WHEEL")
    if not wheel_path:
        if os.environ.get("REQUIRE_JMESPATH_FIXTURE") == "1":
            pytest.fail("exact upstream wheel required in dedicated gate")
        pytest.skip("exact upstream wheel exercised by dedicated gate")
    archive = Path(wheel_path).read_bytes()
    assert v.sha(archive) == v.RELOCATION_ARCHIVE_SHA
    put(root, v.RELOCATION_ARCHIVE, archive)
    with zipfile.ZipFile(io.BytesIO(archive)) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            data = z.read(info)
            if info.filename == v.RELOCATION_MEMBER:
                put(root, v.RELOCATION_DEST, data, 0o444)
            else:
                put(root, v.SITE + "/" + info.filename, data)
        record = z.read("jmespath-1.1.0.dist-info/RECORD")
        msg = BytesParser().parsebytes(z.read("jmespath-1.1.0.dist-info/METADATA"))
    policy_path = Path(__file__).parent / "fixtures/jmespath-data-relocation-v1.json"
    policy_raw = policy_path.read_bytes()
    policy = json.loads(policy_raw)
    receipt = {
        "schema": 1,
        "status": "NONINSTALLED_EVIDENCE_ONLY_NOT_RECEIVER_ACCEPTANCE",
        "source_policy_sha256": v.sha(policy_raw),
        "original_wheel": policy["wheel"],
        "original_record_sha256": v.sha(record),
        "original_member": policy["member"],
        "noninstalled_evidence_path": v.RELOCATION_DEST,
        "noninstalled_sha256": v.RELOCATION_MEMBER_SHA,
        "noninstalled_mode": "0444",
        "all_other_data_members_allowed": False,
        "verified_data_member_count": 1,
        "original_wheel_repacked": False,
        "host_install_policy_accepted": False,
        "installation_authorized": False,
    }
    raw = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()
    assert v.sha(raw) == v.RELOCATION_RECEIPT_SHA
    put(root, v.RELOCATION_RECEIPT, raw)
    evidence = put(root, "evidence/jmespath.json", v.canonical({"fixture_only": True}))
    assert not msg.get_all("Requires-Dist")
    return {"distribution": "jmespath", "version":"1.1.0",
            "archive":v.RELOCATION_ARCHIVE,"sha256":v.RELOCATION_ARCHIVE_SHA,
            "requires_python":msg.get("Requires-Python"),"requires_dist":[],
            "active_dependencies":{},"build_evidence_sha256":v.sha(evidence.read_bytes())}


def test_actual_exact_jmespath_archive_relocation():
    with tempfile.TemporaryDirectory(prefix="zog-preimport-", dir="/root") as t:
        root = Path(t)
        m = fixture(root, relocate=True)
        out = verify(root, m)
        assert out["schema"] == v.RELOCATION_SCHEMA
        assert out["relocation_policy"] == v.RELOCATION_POLICY
        assert out["noninstalled_member_count"] == 1
        assert out["receiver_imported"] is False
        assert out["production_activation_authorized"] is False
        assert rows(root) == m["files"]


@pytest.mark.parametrize("damage", ["v1", "missing-copy", "mode", "bytes", "receipt",
    "receipt-pin", "runtime-script", "renamed-runtime-script", "site-script",
    "extra-evidence", "repack", "archive-version", "unrelated-data"])
def test_exact_relocation_refuses_rehashed_damage(damage):
    with tempfile.TemporaryDirectory(prefix="zog-preimport-", dir="/root") as t:
        root = Path(t)
        m = fixture(root, relocate=True)
        p = root / v.RELOCATION_DEST
        if damage == "v1":
            m["schema"] = v.SCHEMA
            del m["relocation_receipt_sha256"]
        elif damage == "missing-copy":
            p.unlink()
        elif damage == "mode":
            p.chmod(0o555)
        elif damage == "bytes":
            p.chmod(0o644); p.write_bytes(b"changed"); p.chmod(0o444)
        elif damage == "receipt":
            (root / v.RELOCATION_RECEIPT).write_bytes(b"{}")
        elif damage == "receipt-pin":
            m["relocation_receipt_sha256"] = "f"*64
        elif damage in ("runtime-script","renamed-runtime-script","site-script","extra-evidence"):
            dest = {"runtime-script":"rootfs/usr/bin/jp.py",
                    "renamed-runtime-script":"rootfs/usr/bin/other",
                    "site-script":v.SITE+"/"+v.RELOCATION_MEMBER,
                    "extra-evidence":"evidence/noninstalled-wheel-scripts/other/jp.py"}[damage]
            put(root,dest,p.read_bytes(),0o444)
        elif damage == "repack":
            with zipfile.ZipFile(root / v.RELOCATION_ARCHIVE,"a") as z:
                z.comment=b"changed archive"
            next(w for w in m["wheels"] if w["distribution"]=="jmespath")["sha256"]=v.sha((root/v.RELOCATION_ARCHIVE).read_bytes())
        elif damage == "archive-version":
            next(w for w in m["wheels"] if w["distribution"]=="jmespath")["version"]="1.1.1"
        else:
            w = next(w for w in m["wheels"] if w["distribution"]=="synthetic-dep")
            with zipfile.ZipFile(root/w["archive"],"a") as z:
                z.writestr("synthetic_dep-1.0.data/scripts/other.py",b"foreign")
            w["sha256"]=v.sha((root/w["archive"]).read_bytes())
        m["files"] = rows(root)
        with pytest.raises((v.Hold, OSError)):
            verify(root, m)


@pytest.mark.parametrize("name,metadata_name,allowed",[
    ("pyjwt","PyJWT",True),("typing-extensions","typing_extensions",True),
    ("typing-extensions","typing.extensions",True),("pyjwt","foreign",False),
    ("pyjwt","PyJWT\nName: PyJWT",False)])
def test_normalized_dependency_identity_matches_unique_metadata_name(name,metadata_name,allowed):
    # Rebuild the archive and RECORD consistently, with the descriptor
    # retaining the canonical resolver key rather than a rewritten name.
    with tempfile.TemporaryDirectory(prefix="zog-preimport-",dir="/root") as t:
        root=Path(t)
        wheel=build_wheel(root,name,{name.replace("-","_")+".py":b"# fixture"},[],
                          metadata_name=metadata_name)
        fd=v.open_absolute(str(root))
        try:
            if allowed:
                found,members,relocated=v.wheel_members(fd,wheel,rows(root))
                assert found==name and members and relocated is False
            else:
                with pytest.raises(v.Hold,match="metadata differs"):
                    v.wheel_members(fd,wheel,rows(root))
        finally:
            os.close(fd)


def test_original_25_wheel_artifact_readback():
    """Optional private diagnostic artifact, never installed or executed.

    Caller supplies the original ZIP in independently protected custody;
    explicit fixture manifest uses a nonexecuted synthetic interpreter.
    """
    import hashlib
    import tarfile
    import shutil
    artifact=os.environ.get("ZOG_ORIGINAL_RECEIVER_ARTIFACT")
    if not artifact:
        pytest.skip("private artifact requires independently supplied original bytes")
    data=Path(artifact).read_bytes()
    assert v.sha(data)=="32f4b4d44a8b9fad14d512821e4169ce35a16a0ff8cd8907e23fec756e23f9f5"
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        raw=z.read("receiver-wheel-closure.tar.gz")
    assert v.sha(raw)=="92cdea794e0a01ad5389516374bb55bf51ece8488f62bc1908fe6f924b8d3333"
    with tempfile.TemporaryDirectory(prefix="zog-original-receiver-",dir="/root") as t:
        parent=Path(t)
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as tar:
            tar.extractall(parent,filter="data")
        source=parent/"package"; root=parent/"capsule";root.mkdir(mode=0o700)
        inputs=source/"receiver-review-inputs"
        descriptors=json.loads((inputs/"wheels-for-v2-manifest.json").read_bytes())
        for wheel in descriptors:
            archive=wheel["archive"]
            put(root,archive,(source/archive).read_bytes())
            with zipfile.ZipFile(root/archive) as z:
                for item in z.infolist():
                    if item.is_dir():continue
                    if item.filename==v.RELOCATION_MEMBER and wheel["distribution"]=="jmespath":
                        put(root,v.RELOCATION_DEST,z.read(item),0o444)
                    else:put(root,v.SITE+"/"+item.filename,z.read(item))
            name=wheel["distribution"]
            put(root,"evidence/"+name+".json",(inputs/(name+".json")).read_bytes())
        put(root,v.RELOCATION_RECEIPT,(source/"wheel-data-relocation-receipt.json").read_bytes())
        put(root,"evidence/dependency-resolution.json",(inputs/"dependency-resolution.json").read_bytes())
        put(root,v.INTERPRETER,b"#!/bin/sh\nexit 91\n",0o755)
        put(root,v.STDLIB+"/encodings/__init__.py",b"raise RuntimeError('NOT NATIVE')\n")
        put(root,v.STDLIB+"/importlib/__init__.py",b"raise RuntimeError('NOT NATIVE')\n")
        (root/v.STDLIB/"lib-dynload").mkdir()
        manifest={"schema":v.RELOCATION_SCHEMA,"source_revisions":v.SOURCE,
                  "relocation_receipt_sha256":v.RELOCATION_RECEIPT_SHA,
                  "dependency_resolution_sha256":v.sha((inputs/"dependency-resolution.json").read_bytes()),
                  "interpreter":v.INTERPRETER,"import_paths":v.PATHS,"wheels":descriptors,"files":rows(root)}
        out=verify(root,manifest)
        assert out["wheel_count"]==25 and out["installed_member_count"]==2906
        assert out["noninstalled_member_count"]==1
        assert out["target_interpreter_executed"] is False
        assert out["receiver_imported"] is False
        assert out["production_activation_authorized"] is False
