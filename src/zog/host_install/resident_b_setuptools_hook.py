"""Only the selected CP312 setuptools startup hook, never a general .pth allowlist."""
from email.parser import BytesParser
import io
import zipfile

from . import resident_b_two_wheel_evidence as h

STAGE = "resident312-setuptools-final"
DIST = "setuptools-82.0.1.dist-info/"
RECORD = DIST+"RECORD"
HOOK = h.PREFIX+"distutils-precedence.pth"
# Measured from hash-pinned published 82.0.1 wheel a59e3626... and independently
# reviewed upstream source. A native wheel is still selected by its own archive
# digest, actual canonical stage output and external protected source custody.
PINNED = {
    "distutils-precedence.pth": ("2638ce9e2500e572a5e0de7faed6661eb569d1b696fcba07b0dd223da5f5d224",151),
    "_distutils_hack/__init__.py": ("df81e6bcba34ee3e3952f776551fb669143b9490fdd6c4caeb32609f97e985b4",6755),
    "_distutils_hack/override.py": ("12efecf8d17a5486780aa774b5b6c0e70b56932d8864f35df1eb7a18bb759b3a",44),
}
STARTUP = {
    "policy":"setuptools-82.0.1-distutils-local-v1",
    "isolated":True,"site_enabled":True,"dont_write_bytecode":True,
    "setuptools_use_distutils":None,
    "meta_path":[["_distutils_hack","DistutilsMetaFinder"],
                 ["_frozen_importlib","BuiltinImporter"],
                 ["_frozen_importlib","FrozenImporter"],
                 ["_frozen_importlib_external","PathFinder"]],
    "shim_origin":h.PREFIX+"_distutils_hack/__init__.py",
    "distutils_origin":h.PREFIX+"setuptools/_distutils/__init__.py",
    "shim_loaded_at_startup":True,
}

# Known diagnostic archives are barred from the signed generation reader.
# This is an additional refusal, never proof that an unlisted digest is
# native: independently protected generation, build and destination custody
# remain mandatory. The byte predicate below is shared by runner-only audit.
REJECTED_RUNNER_ARCHIVES = frozenset({
    "a59e362652f08dcd477c78bb6e7bd9d80a7995bc73ce773050228a348ce2e5bb",
    "968e19529d83beee036684e578d824930f9437563e9eb65a74e9b5ee4d8b2b55",
    "8b035c2551d8278d602e80b556c06f1e6fa963c5e6c736ab5ad69fc60eb65c00",
    "569ef9ba61315b202de74cc043eb09788d4da13f38c4b4e2fdaa78af15b26c7f",
    "6e695d9ad14bbf3493ea70b9d99fe3b363b2bb57909812b0772fad217f3af5e0",
})

def reject_runner_archive(raw):
    h.need(type(raw) is bytes and 0<len(raw)<=32*1024*1024
           and h.digest(raw) not in REJECTED_RUNNER_ARCHIVES,
           "known CI/reference setuptools archive is not native evidence")

def verify_setuptools(raw, record, claim, files, stage_owners, startup):
    """Validate actual archive/installed RECORD, exact hook, stage and signed probe.

    This is a byte reconciliation predicate, not a startup executor or a
    replacement for independent native measurement before executing Python.
    """
    h.exact(claim,("archive_sha256","record_sha256","record_members","stage_receipt_sha256"),
            "setuptools wheel observation")
    h.need(type(raw) is bytes and 0<len(raw)<=32*1024*1024
           and h.digest(raw)==h.sha(claim["archive_sha256"]),"wrong setuptools archive")
    h.need(type(record) is bytes and h.digest(record)==h.sha(claim["record_sha256"]),
           "wrong setuptools installed RECORD")
    h.need(type(startup) is dict and startup==STARTUP and all(type(startup[k]) is bool
           for k in ("isolated","site_enabled","dont_write_bytecode","shim_loaded_at_startup")),
           "unselected setuptools startup behavior")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist()
        h.need(0<len(infos)<=5000 and sum(i.file_size for i in infos)<=64*1024*1024,
               "setuptools archive bounds")
        payload={}
        for i in infos:
            p=h.safe(i.filename)
            h.need(p not in payload and not i.is_dir() and
                   (i.external_attr>>16)&0o170000 in (0,0o100000),"foreign setuptools archive entry")
            h.need(p in PINNED or p.startswith(("setuptools/",DIST)),
                   "unexpected setuptools wheel namespace")
            h.need(not p.endswith((".pyc",".so")) and "__pycache__" not in p.split("/")
                   and (not p.endswith(".pth") or p=="distutils-precedence.pth"),
                   "unexpected setuptools executable hook or extension")
            payload[p]=z.read(i)
        h.need(set(PINNED)<set(payload) and {RECORD,DIST+"METADATA",DIST+"WHEEL",
               "setuptools/__init__.py","setuptools/_distutils/__init__.py"}<=set(payload),
               "missing selected setuptools bytes")
        for p,expected in PINNED.items():
            h.need((h.digest(payload[p]),len(payload[p]))==expected,
                   "setuptools hook or shim bytes differ")
        meta=BytesParser().parsebytes(payload[DIST+"METADATA"])
        wheel=BytesParser().parsebytes(payload[DIST+"WHEEL"])
        h.need(meta.get_all("Name")==["setuptools"] and meta.get_all("Version")==["82.0.1"]
               and wheel.get_all("Tag")==["py3-none-any"]
               and wheel.get_all("Root-Is-Purelib")==["true"],"wrong setuptools version or wheel ABI")
        archive_rows=h._record(payload[RECORD],RECORD)
        h.need(set(archive_rows)==set(payload),"setuptools archive RECORD ownership differs")
        for p,row in archive_rows.items():
            if row is not None:
                h.need(row==(h.digest(payload[p]),len(payload[p])),"setuptools archive RECORD bytes differ")
        installed=h._record(record,RECORD,installed=True)
        owners={h.PREFIX+p for p in payload}
        h.need(set(installed)==owners and type(claim["record_members"]) is int
               and len(owners)==claim["record_members"],"setuptools installed RECORD ownership differs")
        h.need(owners=={p for p,s in stage_owners.items() if s==STAGE and p.startswith(h.PREFIX)},
               "setuptools canonical stage ownership differs from RECORD")
        for p,row in installed.items():
            b=record if row is None else payload[p[len(h.PREFIX):]]
            expected=(h.digest(b),len(b))
            f=files[p]
            h.need((row is None or row==expected) and (f["sha256"],f["size"])==expected
                   and f["uid"]==f["gid"]==0 and not f["mode"]&0o022,
                   "setuptools installed bytes or ownership differ")
            if p[len(h.PREFIX):] in PINNED:
                h.need(f["mode"]==0o644,"wrong startup hook or shim mode")
    return owners
