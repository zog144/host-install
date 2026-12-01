"""Independent pre-import capsule verifier; no Zog or target imports.

Run using an independently trusted OS interpreter with -I -S -B. The
approved manifest is external to the capsule. This command verifies bytes,
not a native execution grant. It never executes the selected interpreter.
"""
from __future__ import annotations

import argparse
import base64
import csv
from email.parser import BytesParser
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import zipfile

SCHEMA = "zog-issuer-receiver-preimport-capsule-v1"
RELOCATION_SCHEMA = "zog-issuer-receiver-preimport-capsule-v2"
RELOCATION_POLICY = "zog.receiver-wheel.data-relocation.jmespath-1.1.0.v1"
RELOCATION_ARCHIVE = "wheelhouse/jmespath-1.1.0-py3-none-any.whl"
RELOCATION_ARCHIVE_SHA = "a5663118de4908c91729bea0acadca56526eb2698e83de10cd116ae0f4e97c64"
RELOCATION_MEMBER = "jmespath-1.1.0.data/scripts/jp.py"
RELOCATION_MEMBER_SHA = "3c33be32db89ef63e1efceabd80c34e70679ab6d86260b9ebfd1b4c415e8388f"
RELOCATION_DEST = "evidence/noninstalled-wheel-scripts/jmespath-1.1.0/jp.py"
RELOCATION_RECEIPT = "evidence/wheel-data-relocation-receipt.json"
# Exact diagnostic receipt, not a signature or installation approval.
RELOCATION_RECEIPT_SHA = "01abf9e9873652e98b4a046d6954cccf37415103d5c96a840f1275d52d1d47ad"
SOURCE = {
    "root-control": "7cea07336aacee09449597ac208ba5207ed2e51f",
    "host-identify": "4a176373ff4cb47a66a8ab1b5fd3d6ff01ff2a3b",
    "host-install": "7fc1e23d15322f36d7e3ca36909bd878ff05972b",
    "host-deploy": "e4aca5ae832b6a8bc02795db650ada9dfd1224c8",
}
SITE = "rootfs/opt/zog/receiver-site"
INTERPRETER = "rootfs/usr/bin/python3.12"
STDLIB = "rootfs/usr/lib/python3.12"
PATHS = ["/usr/lib/python3.12", "/usr/lib/python3.12/lib-dynload",
         "/opt/zog/receiver-site"]
CRITICAL = {
    "zog/root_control/issuer_https_receiver.py":
        "277bd253f5a9e329d8b270898ae46f0a1b6f8d998f866d95ebb5de31769463ae",
    "zog/root_control/issuer_receipt_common.py":
        "8223f58809fa5baedbd99041577961d8cf431bf194737761e2c1f3cf5f6727eb",
}
HEX = re.compile(r"[0-9a-f]{64}\Z")
MAX_FILES = 200000
MAX_BYTES = 8 * 1024**3
MAX_METADATA = 16 * 1024**2


class Hold(ValueError):
    pass


def need(value, why):
    if not value:
        raise Hold(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def relative(name):
    need(type(name) is str and name and not name.startswith("/")
         and "\\" not in name and all(x not in ("", ".", "..")
                                     for x in name.split("/")),
         "unsafe relative capsule member")
    return name


def name_of(value):
    need(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value),
         "invalid distribution name")
    return re.sub(r"[-_.]+", "-", value).lower()


def exact(value, keys):
    need(type(value) is dict and set(value) == set(keys.split()),
         "invalid closed manifest fields")


def protected(st, directory=False):
    need((stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))
         and (st.st_uid, st.st_gid) == (0, 0)
         and not st.st_mode & 0o7022
         and (directory or st.st_nlink == 1), "unprotected capsule object")


def identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def open_absolute(path):
    path = os.fspath(path)
    need(path.startswith("/") and os.path.normpath(path) == path
         and path != "/", "canonical absolute capsule path required")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        protected(os.fstat(fd), True)
        for part in path[1:].split("/"):
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY |
                          os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nxt
            protected(os.fstat(fd), True)
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_file(parent, leaf, device, *, limit, capture=False):
    before = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
    protected(before)
    need(before.st_dev == device and before.st_size <= limit,
         "foreign device or oversized capsule file")
    fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW |
                 os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    try:
        need(identity(before) == identity(os.fstat(fd)), "capsule file replaced")
        h, size, data = hashlib.sha256(), 0, bytearray()
        while chunk := os.read(fd, 1024 * 1024):
            size += len(chunk)
            need(size <= limit, "capsule file exceeds bound")
            h.update(chunk)
            if capture:
                data.extend(chunk)
        need(size == before.st_size and identity(before) == identity(os.fstat(fd))
             == identity(os.stat(leaf, dir_fd=parent, follow_symlinks=False)),
             "capsule file changed during observation")
        row = {"kind": "file", "mode": stat.S_IMODE(before.st_mode),
               "size": size, "sha256": h.hexdigest()}
        return row, bytes(data) if capture else None
    finally:
        os.close(fd)


def inventory(root):
    rows = {}
    device = os.fstat(root).st_dev
    total = 0

    def walk(parent, prefix):
        nonlocal total
        before = os.fstat(parent)
        protected(before, True)
        names = sorted(os.listdir(parent))
        for name in names:
            path = relative(prefix + name)
            need(len(rows) < MAX_FILES, "capsule exceeds entry bound")
            st = os.stat(name, dir_fd=parent, follow_symlinks=False)
            need(st.st_dev == device, "nested capsule mount")
            if stat.S_ISDIR(st.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY |
                                os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                try:
                    need(identity(st) == identity(os.fstat(child)), "directory replaced")
                    protected(st, True)
                    rows[path] = {"kind": "directory", "mode": stat.S_IMODE(st.st_mode)}
                    walk(child, path + "/")
                    need(identity(st) == identity(os.fstat(child))
                         == identity(os.stat(name, dir_fd=parent, follow_symlinks=False)),
                         "directory changed")
                finally:
                    os.close(child)
            else:
                row, _ = read_file(parent, name, device, limit=MAX_BYTES-total)
                total += row["size"]
                rows[path] = row
        need(sorted(os.listdir(parent)) == names and identity(before) == identity(os.fstat(parent)),
             "capsule directory changed")
    walk(root, "")
    return rows


def open_member(root, path):
    parts = relative(path).split("/")
    fd = os.dup(root)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY |
                          os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = nxt
            protected(os.fstat(fd), True)
        child = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW |
                        os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        try:
            protected(os.fstat(child))
            need(os.fstat(child).st_dev == os.fstat(root).st_dev,
                 "foreign capsule member device")
            return child
        except BaseException:
            os.close(child)
            raise
    finally:
        os.close(fd)


def wheel_members(root, wheel, inventory_rows, *, relocation=None):
    exact(wheel, "distribution version archive sha256 requires_python requires_dist active_dependencies build_evidence_sha256")
    distribution = name_of(wheel["distribution"])
    archive = relative(wheel["archive"])
    need(archive.startswith("wheelhouse/") and archive.endswith(".whl")
         and archive.count("/") == 1 and HEX.fullmatch(wheel["sha256"])
         and HEX.fullmatch(wheel["build_evidence_sha256"])
         and inventory_rows[archive]["sha256"] == wheel["sha256"],
         "wheel archive or independent build evidence pin differs")
    fd = open_member(root, archive)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        h = hashlib.file_digest(stream, "sha256").hexdigest()
        need(h == wheel["sha256"], "opened wheel hash differs")
        stream.seek(0)
        with zipfile.ZipFile(stream) as z:
            members = {}
            seen_names = set()
            total = 0
            relocated = False
            for info in z.infolist():
                name = relative(info.filename.rstrip("/"))
                need(name not in seen_names, "duplicate wheel member")
                seen_names.add(name)
                # This candidate uses a directly expanded flat wheel scheme.
                # Unsupported .data relocation and generated scripts must be
                # separately reviewed rather than omitted from verification.
                special = (relocation is not None and distribution == "jmespath"
                           and wheel["distribution"] == "jmespath" and wheel["version"] == "1.1.0"
                           and archive == RELOCATION_ARCHIVE and h == RELOCATION_ARCHIVE_SHA
                           and name == RELOCATION_MEMBER and not info.is_dir())
                need((special or not any(p.endswith(".data") for p in name.split("/")))
                     and not any(p == "__pycache__" for p in name.split("/"))
                     and not name.endswith((".pth", ".pyc", ".pyo"))
                     and PurePosixPath(name).name not in ("sitecustomize.py", "usercustomize.py"),
                     "unsupported or executable startup hook in wheel")
                mode = (info.external_attr >> 16) & 0xffff
                need(stat.S_IFMT(mode) in (0, stat.S_IFREG, stat.S_IFDIR)
                     and not info.flag_bits & 1, "linked or encrypted wheel member")
                if special:
                    need(mode == 0o100755 and info.file_size == 1685,
                         "relocated script ZIP mode or size differs")
                if info.is_dir():
                    continue
                total += info.file_size
                need(len(members) < MAX_FILES and total <= MAX_BYTES,
                     "wheel expansion exceeds bound")
                with z.open(info) as payload:
                    digest = hashlib.file_digest(payload, "sha256").hexdigest()
                if special:
                    need(digest == RELOCATION_MEMBER_SHA, "relocated script digest differs")
                    relocated = True
                members[name] = {"size": info.file_size, "sha256": digest}
            metadata = [n for n in members if n.endswith(".dist-info/METADATA")]
            need(len(metadata) == 1, "wheel metadata ambiguous")
            prefix = metadata[0].rsplit("/", 1)[0]
            record = prefix + "/RECORD"
            need(record in members and prefix + "/WHEEL" in members
                 and all(members[x]["size"] <= MAX_METADATA
                         for x in (metadata[0], record, prefix + "/WHEEL")),
                 "wheel metadata/RECORD absent or oversized")
            msg = BytesParser().parsebytes(z.read(metadata[0]))
            # Core metadata preserves the original project spelling; the
            # reviewed graph uses PEP 503 names. Do not rewrite wheel bytes
            # or accept multiple Name headers.
            names = msg.get_all("Name") or []
            need(len(names) == 1 and name_of(names[0]) == distribution
                 and msg.get_all("Version") == [wheel["version"]]
                 and msg.get("Requires-Python") == wheel["requires_python"]
                 and (msg.get_all("Requires-Dist") or []) == wheel["requires_dist"],
                 "wheel metadata differs from reviewed dependency lock")
            seen = set()
            for row in csv.reader(io.StringIO(z.read(record).decode("utf-8"))):
                need(len(row) == 3, "invalid wheel RECORD row")
                path, value, size = row
                need(path in members and path not in seen, "foreign or duplicate RECORD member")
                seen.add(path)
                if path == record:
                    need(value == size == "", "RECORD must be self-unhashed")
                else:
                    expected = "sha256=" + base64.urlsafe_b64encode(
                        bytes.fromhex(members[path]["sha256"])).decode().rstrip("=")
                    need(value == expected and size == str(members[path]["size"]),
                         "wheel RECORD member differs")
            need(seen == set(members), "wheel RECORD does not cover complete archive")
            if relocated:
                need(record == "jmespath-1.1.0.dist-info/RECORD"
                     and relocation["original_record_sha256"] == members[record]["sha256"],
                     "relocation receipt original RECORD differs")
            for path, expected in members.items():
                if relocated and path == RELOCATION_MEMBER:
                    row = inventory_rows.get(RELOCATION_DEST)
                    need(row == {"kind": "file", "mode": 0o444, **expected},
                         "noninstalled evidence bytes or mode differ")
                    continue
                row = inventory_rows.get(SITE + "/" + path)
                need(row and row["kind"] == "file"
                     and all(row[k] == v for k, v in expected.items()),
                     "expanded installed wheel bytes differ: " + path)
        need(identity(before) == identity(os.fstat(stream.fileno())), "opened wheel changed")
    if relocated:
        del members[RELOCATION_MEMBER]
    return distribution, members, relocated


def verify(capsule, manifest_raw, approved_sha):
    need(type(approved_sha) is str and HEX.fullmatch(approved_sha)
         and sha(manifest_raw) == approved_sha, "independently approved manifest SHA required")
    manifest = json.loads(manifest_raw, object_pairs_hook=unique)
    need(canonical(manifest) == manifest_raw, "manifest is not canonical")
    schema = manifest.get("schema")
    relocating = schema == RELOCATION_SCHEMA
    fields = "schema source_revisions dependency_resolution_sha256 interpreter import_paths files wheels"
    exact(manifest, fields + (" relocation_receipt_sha256" if relocating else ""))
    need(schema in (SCHEMA, RELOCATION_SCHEMA) and manifest["source_revisions"] == SOURCE
         and type(manifest["dependency_resolution_sha256"]) is str
         and HEX.fullmatch(manifest["dependency_resolution_sha256"])
         and manifest["interpreter"] == INTERPRETER and manifest["import_paths"] == PATHS,
         "reviewed source/runtime selection differs")
    root = open_absolute(capsule)
    try:
        observed = inventory(root)
        need(observed == manifest["files"], "complete capsule inventory differs")
        need(observed[INTERPRETER]["kind"] == "file"
             and observed[INTERPRETER]["mode"] & 0o111
             and observed[STDLIB + "/encodings/__init__.py"]["kind"] == "file"
             and observed[STDLIB + "/importlib/__init__.py"]["kind"] == "file"
             and observed[STDLIB + "/lib-dynload"]["kind"] == "directory",
             "target interpreter/stdlib closure missing")
        need("rootfs/usr/lib/python312.zip" not in observed,
             "unexpected implicit interpreter zip")
        relocation = None
        if relocating:
            need(manifest["relocation_receipt_sha256"] == RELOCATION_RECEIPT_SHA
                 and observed.get(RELOCATION_RECEIPT, {}).get("sha256") == RELOCATION_RECEIPT_SHA,
                 "exact independently reviewed diagnostic relocation receipt required")
            fd = open_member(root, RELOCATION_RECEIPT)
            with os.fdopen(fd, "rb") as stream:
                receipt_raw = stream.read(MAX_METADATA + 1)
            need(len(receipt_raw) <= MAX_METADATA and sha(receipt_raw) == RELOCATION_RECEIPT_SHA,
                 "opened relocation receipt differs")
            relocation = json.loads(receipt_raw, object_pairs_hook=unique)
            exact(relocation, "schema status source_policy_sha256 original_wheel original_record_sha256 original_member noninstalled_evidence_path noninstalled_sha256 noninstalled_mode all_other_data_members_allowed verified_data_member_count original_wheel_repacked host_install_policy_accepted installation_authorized")
            need(relocation["schema"] == 1
                 and relocation["status"] == "NONINSTALLED_EVIDENCE_ONLY_NOT_RECEIVER_ACCEPTANCE"
                 and relocation["original_wheel"] == {"distribution":"jmespath","version":"1.1.0",
                     "filename":RELOCATION_ARCHIVE.split("/")[-1],"sha256":RELOCATION_ARCHIVE_SHA}
                 and relocation["original_member"] == {"source":RELOCATION_MEMBER,"sha256":RELOCATION_MEMBER_SHA,
                     "size":1685,"wheel_zip_mode":"100755",
                     "record_hash":"sha256=PDO-MtuJ72Ph786r2Aw05wZ5q22GJguev9G0xBXoOI8"}
                 and relocation["noninstalled_evidence_path"] == RELOCATION_DEST
                 and relocation["noninstalled_sha256"] == RELOCATION_MEMBER_SHA
                 and relocation["noninstalled_mode"] == "0444"
                 and relocation["verified_data_member_count"] == 1
                 and all(relocation[k] is False for k in ("all_other_data_members_allowed",
                     "original_wheel_repacked","host_install_policy_accepted","installation_authorized")),
                 "relocation receipt scope differs")
        else:
            need(RELOCATION_RECEIPT not in observed and RELOCATION_DEST not in observed,
                 "historical manifest cannot select relocation")
        wheels = {}
        relocated_count = 0
        installed = set()
        archives = set()
        for wheel in manifest["wheels"]:
            name, members, relocated = wheel_members(root, wheel, observed, relocation=relocation)
            relocated_count += int(relocated)
            need(name not in wheels and wheel["archive"] not in archives
                 and not installed.intersection(members), "duplicate wheel or installed member")
            wheels[name] = wheel
            archives.add(wheel["archive"])
            installed.update(members)
        need(relocated_count == int(relocating), "relocation must account for exactly one selected archive member")
        if relocating:
            need({p for p, row in observed.items()
                  if p.startswith("evidence/noninstalled-wheel-scripts/") and row["kind"] == "file"}
                 == {RELOCATION_DEST}, "unexpected relocated evidence owner")
            need(not any(p.startswith("rootfs/") and
                         (row.get("sha256") == RELOCATION_MEMBER_SHA
                          or PurePosixPath(p).name == "jp.py"
                          or any(part.endswith(".data") for part in p.split("/")))
                         for p, row in observed.items()), "noninstalled script or wheel data in runtime")
        need(set(SOURCE) <= set(wheels), "required selected components missing")
        # An independently reviewed resolver in the trusted build environment
        # evaluates PEP 508 requirements/markers for this selected target.
        # Bind the actual retained evidence to the complete observed closure.
        resolution_path = "evidence/dependency-resolution.json"
        need(observed[resolution_path]["sha256"] == manifest["dependency_resolution_sha256"],
             "dependency resolver evidence differs")
        fd = open_member(root, resolution_path)
        with os.fdopen(fd, "rb") as stream:
            raw = stream.read(MAX_METADATA + 1)
        need(len(raw) <= MAX_METADATA and sha(raw) == manifest["dependency_resolution_sha256"],
             "opened dependency resolution differs")
        resolution = json.loads(raw, object_pairs_hook=unique)
        need(canonical(resolution) == raw and resolution == {
            "schema": "zog-issuer-receiver-reviewed-dependency-resolution-v1",
            "python": "3.12", "platform": "linux-x86_64",
            "wheels": {name: {k: wheel[k] for k in (
                "version", "sha256", "requires_python", "requires_dist",
                "active_dependencies", "build_evidence_sha256")}
                for name, wheel in sorted(wheels.items())}},
             "resolved dependency evidence does not bind selected target and every wheel")
        for name, wheel in wheels.items():
            evidence = "evidence/" + name + ".json"
            need(observed[evidence]["sha256"] == wheel["build_evidence_sha256"],
                 "wheel build evidence differs")
        # Exact active dependency graph is resolved/reviewed independently
        # from the target, with markers for the selected Python/platform.
        # Runtime never imports packaging or target modules to resolve it.
        reached = set(SOURCE)
        while True:
            prior = set(reached)
            for name in prior:
                edges = wheels[name]["active_dependencies"]
                need(type(edges) is dict and all(k in wheels and
                         wheels[k]["version"] == v for k, v in edges.items()),
                     "reviewed dependency closure incomplete")
                reached.update(edges)
            if prior == reached:
                break
        need(reached == set(wheels), "unselected wheel in capsule")
        need({p for p, row in observed.items() if p.startswith("wheelhouse/")
              and row["kind"] == "file"} == archives,
             "unreviewed archive in wheelhouse")
        need({p[len(SITE)+1:] for p, row in observed.items()
              if p.startswith(SITE + "/") and row["kind"] == "file"} == installed,
             "unowned installed import file")
        for path, expected in CRITICAL.items():
            need(observed[SITE + "/" + path]["sha256"] == expected,
                 "selected receiver source bytes differ")
        need(not any(p.endswith((".pyc", ".pyo", ".pth")) or
                     "__pycache__" in p.split("/") or
                     PurePosixPath(p).name in ("sitecustomize.py", "usercustomize.py")
                     for p in observed), "ambient import hook or bytecode")
        need(inventory(root) == observed, "capsule changed during verification")
        named = open_absolute(capsule)
        try:
            need(identity(os.fstat(root)) == identity(os.fstat(named)),
                 "capsule root replaced")
        finally:
            os.close(named)
        return {"schema": schema, "manifest_sha256": approved_sha,
                **({"relocation_policy": RELOCATION_POLICY,
                    "relocation_receipt_sha256": RELOCATION_RECEIPT_SHA,
                    "noninstalled_member_count": relocated_count} if relocating else {}),
                "inventory_sha256": sha(canonical(observed)),
                "wheel_count": len(wheels), "installed_member_count": len(installed),
                "interpreter_sha256": observed[INTERPRETER]["sha256"],
                "launch_python_flags": ["-I", "-S", "-B"],
                "allowed_import_paths": PATHS,
                "target_interpreter_executed": False,
                "receiver_imported": False,
                "native_immutable_mount_verified": False,
                "production_activation_authorized": False}
    finally:
        os.close(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capsule", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--approved-manifest-sha256", required=True)
    args = parser.parse_args()
    need(os.geteuid() == 0 and sys.flags.isolated and sys.flags.no_site
         and sys.flags.dont_write_bytecode, "independent root verifier requires -I -S -B")
    path = Path(args.manifest)
    parent = open_absolute(str(path.parent))
    try:
        _, raw = read_file(parent, path.name, os.fstat(parent).st_dev,
                           limit=64*1024**2, capture=True)
    finally:
        os.close(parent)
    print(json.dumps(verify(args.capsule, raw, args.approved_manifest_sha256), sort_keys=True))


if __name__ == "__main__":
    main()
