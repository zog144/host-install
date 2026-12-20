"""Read-only destination compiler observation, not an authority or launcher.

The independent owner selects the input bytes and the expected digest. Only a
new protected report directory is written. Freshness remeasures the installed
closure, never the compiler generation. No account, service or grant action.
"""
import argparse
import base64
import csv
import ctypes
import grp
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shlex
import socket
import stat
import subprocess
import sys
import time
import uuid
import zipfile

KIND = "zog-compiler-destination-installation-evidence-v1"
ROLES = ("accounts", "storage", "runtime", "services", "journal", "identity", "fence")
LIMIT = 128 * 1024 * 1024
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
SUMMARY_LIMIT = 1024 * 1024
SELECTION = "zog-compiler-installation-selection-v1"
FIXED = {"image-build": "6f4496d9887ecb8b6d56b6db7a09e98b6835b628",
         "box-control": "de44fc95945bb957bc3799f784bdf36679b16117",
         "root-control": "6d75a571bb3cc87d4d7fb026ee7405966f122032",
         "build-record": "c2e7af62c78b0d7f8a9be66f697b169df5da0b72"}


COMPATIBLE = dict(FIXED, **{"image-build":"3d30d77b9a66c8efbbda546dd686edec6a7975f0", "box-control":"007bc2ff8b87ee2270b74a1adb7b7ca46e83132c",
    "root-control":"6d75a571bb3cc87d4d7fb026ee7405966f122032", "host-deploy":"2782a64eeee611c5e07e6442c297388dd96bb9a7"})

def compatible(sources):
    return all(sources.get(k)==v for k,v in COMPATIBLE.items())


class Hold(ValueError):
    pass


def need(ok, msg):
    if not ok:
        raise Hold(msg)


def fields(value, keys):
    need(type(value) is dict and set(value) == set(keys.split()), "unexpected evidence fields")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hexdigest(value):
    need(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "invalid SHA256")
    return value


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                       allow_nan=False) + "\n").encode("ascii")


def decode(raw):
    def pairs(items):
        result = {}
        for k, v in items:
            need(k not in result, "duplicate JSON key")
            result[k] = v
        return result
    def bad(_):
        raise Hold("nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def path(value):
    p = Path(value)
    need(p.is_absolute() and str(p) == str(value) and p.resolve() == p,
         "noncanonical path")
    return p


def stamp(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def trusted(s, directory=False, native_bytecode=False):
    need(s.st_uid == 0 and s.st_gid == 0 and not s.st_mode & 0o022
         and (stat.S_ISDIR(s.st_mode) if directory else
              stat.S_ISREG(s.st_mode) and (s.st_nlink == 1 or native_bytecode)),
         "unprotected installation evidence path")


def directory(p, protect=False):
    p = path(p)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        if protect:
            trusted(os.fstat(fd), True)
        for part in p.parts[1:]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                          dir_fd=fd)
            os.close(fd)
            fd = nxt
            if protect:
                trusted(os.fstat(fd), True)
        return fd
    except BaseException:
        os.close(fd)
        raise


def mount_id(fd):
    return int(next(line.split()[1] for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
                    if line.startswith("mnt_id:")))


def read(p, *, limit=LIMIT, content=True, native_bytecode=False):
    p = path(p)
    parent = directory(p.parent, True)
    try:
        fd = os.open(p.name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            before = os.fstat(fd)
            trusted(before, native_bytecode=native_bytecode)
            need(before.st_size <= limit, "selected file exceeds read bound")
            with open(f"/proc/self/fd/{fd}", "rb") as stream:
                need(stamp(os.fstat(stream.fileno())) == stamp(before), "file redirected")
                if content:
                    raw = stream.read(limit + 1)
                    need(len(raw) == before.st_size, "file size changed")
                    digest = sha(raw)
                else:
                    raw = None
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                need(stamp(os.fstat(stream.fileno())) == stamp(before) ==
                     stamp(os.stat(p.name, dir_fd=parent, follow_symlinks=False)) ==
                     stamp(p.lstat()), "file changed during observation")
            return raw, dict(path=str(p), sha256=digest, size=before.st_size,
                             inode=[before.st_dev, before.st_ino], uid=before.st_uid,
                             gid=before.st_gid, mode=stat.S_IMODE(before.st_mode),
                             mtime_ns=before.st_mtime_ns,ctime_ns=before.st_ctime_ns,
                             mount_id=mount_id(fd), **({"native_link_count": before.st_nlink} if native_bytecode and before.st_nlink > 1 else {}))
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def bound(ref, *, limit=LIMIT):
    fields(ref, "path sha256")
    raw, row = read(ref["path"], limit=limit)
    need(row["sha256"] == hexdigest(ref["sha256"]), "selected file digest differs")
    return raw, row


def boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def backing(p):
    p = path(p)
    fd = directory(p)
    try:
        s = os.fstat(fd)
        mid = mount_id(fd)
        rows = [line.split() for line in Path("/proc/self/mountinfo").read_text().splitlines()]
        row, = [r for r in rows if r[0] == str(mid)]
        sep = row.index("-")
        need([s.st_dev, s.st_ino] == [p.stat().st_dev, p.stat().st_ino], "backing replaced")
        return dict(path=str(p), inode=[s.st_dev, s.st_ino], mount_id=mid,
                    major_minor=row[2], root=row[3], source=row[sep+2],
                    fstype=row[sep+1], boot_id=boot()), row
    finally:
        os.close(fd)


def unescape(s):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), s)


def command(args):
    # Only internally constructed arguments to approved tools, never a shell.
    r = subprocess.run([str(a) for a in args], env=ENV, cwd="/", stdin=subprocess.DEVNULL,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, check=True)
    return r.stdout.decode("utf-8")


def pair(v):
    need(type(v) is list and len(v) == 2 and all(type(i) is int and 0 < i < 2**31 for i in v),
         "explicit nonroot UID:GID pair required")
    return tuple(v)


def access(p, ids, bits):
    s = p.lstat()
    need(not stat.S_ISLNK(s.st_mode), "redirected access path")
    mask = (s.st_mode >> (6 if s.st_uid == ids[0] else 3 if s.st_gid == ids[1] else 0)) & 7
    need(mask & bits == bits, "selected numeric identity lacks mode access: " + str(p))
    # A named ACL can change actual access even when mode bits agree.
    need(not any(a.startswith("system.posix_acl_") for a in os.listxattr(p, follow_symlinks=False)),
         "ACL requires separately reviewed access evidence")


def account(ids):
    uid, gid = ids
    u, g = pwd.getpwuid(uid), grp.getgrgid(gid)
    need(u.pw_gid == gid and pwd.getpwnam(u.pw_name) == u and grp.getgrnam(g.gr_name) == g,
         "numeric account reverse mapping differs")
    need([a for a in pwd.getpwall() if a.pw_uid == uid] == [u]
         and [a for a in grp.getgrall() if a.gr_gid == gid] == [g],
         "duplicate or incomplete account enumeration")
    # Limit initial support to files NSS; remote sources can hide collisions.
    nss = Path("/etc/nsswitch.conf").read_text()
    for key in ("passwd", "group"):
        rows = [line.partition(":")[2].split("#")[0].split()
                for line in nss.splitlines() if line.startswith(key + ":")]
        need(rows in ([["files"]], [["files", "systemd"]]), "NSS enumeration not proven for non-files account source")
        # systemd dynamic identities are not reliably enumerable. Require
        # the actual selected account to be a unique static local record.
        key_path=Path("/etc/passwd" if key=="passwd" else "/etc/group")
        wanted=uid if key=="passwd" else gid
        name=u.pw_name if key=="passwd" else g.gr_name
        records=[line.split(":") for line in key_path.read_text().splitlines() if line and not line.startswith("#")]
        need(sum(len(r)>2 and r[2]==str(wanted) for r in records)==1
             and sum(len(r)>2 and r[0]==name and r[2]==str(wanted) for r in records)==1
             and not 61184<=wanted<=65519,"selected account is not a unique static local record")
    return dict(uid=uid, gid=gid, user=u.pw_name, group=g.gr_name, home=u.pw_dir,
                shell=u.pw_shell, supplementary=sorted(set(os.getgrouplist(u.pw_name, gid))))


def accounts(owner):
    ids, peer = pair(owner["project_owner"]), pair(owner["controller_peer"])
    a, b = account(ids), account(peer)
    project, state = path(owner["project_path"]), path(owner["state_path"])
    need(state == project / "state", "STATE must be canonical Project/state")
    # PR48 producer runs with actual Project owner; the installed in-process
    # Box-control adapter uses exactly that same EUID/EGID on the wire.
    need(ids == peer, "selected peer differs from in-process producer; no supported peer substitution")
    home = path(a["home"])
    need(project.is_relative_to(home), "nonroot Box-control Project outside selected account home")
    for p in (project, state, project / "package"):
        s = p.lstat()
        need(stat.S_ISDIR(s.st_mode) and (s.st_uid, s.st_gid) == ids, "selected Project owner differs")
        for parent in p.parents:
            access(parent, ids, 1)
        access(p, ids, 7 if p != project / "package" else 5)
    return dict(project_owner=a, controller_peer=b, peer_transport="in-process-same-effective-ids",
                authenticated_peer="not-observed")


def device_matches(expected,serial,model):
    # Map the observed NVMe serial to the independently supplied EBS ID
    # without changing the owner selection or accepting an arbitrary disk.
    if re.fullmatch(r"vol-[0-9a-f]+",expected):
        return model=="Amazon Elastic Block Store" and serial in (expected,expected.replace("-","",1))
    return serial==expected


def host_state_source(mount_root):
    """Interpret the explicitly selected mount root, never choose a directory.

    The actual Host-install STATE root stays root:root. The compiler may use
    a separately owner-selected, existing top-level directory of that
    filesystem, bound at canonical Project/state. No creation or chmod.
    """
    from .state_contract import ACCOUNTS
    need(type(mount_root) is str and mount_root.startswith("/") and
         str(Path(mount_root))==mount_root and len(Path(mount_root).parts)==2
         and not Path(mount_root).name.startswith(".") and
         Path(mount_root).name not in ACCOUNTS["users"],
         "select a separate compiler directory on physical /state, not the protected Host STATE root")
    return Path("/state")/Path(mount_root).name


def check_host_state_alias(owner, logical, logical_row):
    selected=owner["state_backing"]
    need(selected["backend"]=="dedicated-filesystem" and
         selected["mount_path"]==owner["state_path"],"selected compiler STATE must be a dedicated-filesystem bind at Project/state")
    source=host_state_source(selected["mount_root"])
    physical, physical_row=backing("/state")
    source_backing, source_row=backing(source)
    # Same physical filesystem, exact selected source directory and
    # distinct logical bind mount. No path alias/symlink substitution.
    def rw(row):
        return "rw" in row[5].split(",") and "rw" in row[row.index("-")+3].split(",")
    need(physical_row[4]=="/state" and physical_row[3]=="/"
         and physical["fstype"]=="ext4" and rw(physical_row)
         and physical["mount_id"]==source_backing["mount_id"]
         and source_row==physical_row
         and logical_row[4]==owner["state_path"] and logical["root"]==logical_row[3]
         and unescape(logical["root"])==selected["mount_root"]
         and logical["mount_id"]!=physical["mount_id"]
         and all(logical[k]==source_backing[k] for k in ("inode","major_minor","source","fstype","boot_id"))
         and all(logical[k]==physical[k] for k in ("major_minor","source","fstype","boot_id"))
         and rw(logical_row),
         "logical compiler STATE does not bind the exact selected physical /state directory")
    st=source.lstat()
    need(stat.S_ISDIR(st.st_mode) and [st.st_uid,st.st_gid]==owner["project_owner"],
         "physical compiler directory owner differs")
    return dict(physical=physical,source=source_backing,logical=logical)


def storage(owner):
    fields(owner["state_backing"], "backend filesystem_uuid partition_uuid device_identity mount_path mount_root")
    expected = owner["state_backing"]
    # Storage layout is independently selected, not a runtime capability.
    # A non-root mount root is supported only through the exact physical
    # Host STATE alias contract below; ordinary and full filesystem mounts
    # retain their existing device and mount identity checks.
    host_state = (expected["backend"] == "dedicated-filesystem" and
                  expected["mount_root"] != "/")
    project, _ = backing(owner["project_path"])
    state, row = backing(owner["state_path"])
    sep = row.index("-")
    need("rw" in row[5].split(",") and "rw" in row[sep+3].split(",")
         and state["fstype"] in ("ext4", "xfs"), "unsupported or read-only STATE")
    point = path(unescape(row[4]))
    need(str(point) == expected["mount_path"] and unescape(row[3]) == expected["mount_root"],
         "selected mount differs")
    if expected["backend"] == "dedicated-filesystem":
        need(point!=Path("/") and path(owner["state_path"]).is_relative_to(point) and (row[3]=="/" or host_state), "dedicated STATE mount differs")
    else:
        need(expected["backend"] == "root-directory" and point == Path("/")
             and row[3] == "/" and project["mount_id"] == state["mount_id"],
             "unsupported directory-backed STATE")
    device = Path(unescape(row[sep+2])).resolve(strict=True)
    st = device.stat()
    need(stat.S_ISBLK(st.st_mode) and f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}" == row[2],
         "STATE device identity differs")
    details = decode(command(["/usr/bin/lsblk", "--json", "--nodeps", "-o",
                              "PATH,UUID,PARTUUID,SERIAL,MODEL,MAJ:MIN", device]).encode())
    dev, = details["blockdevices"]
    # Device identity is the exact owner-selected serial of actual partition
    # or its parent disk; no substitution of EBS or partition IDs.
    if not dev.get("serial"):
        parent = command(["/usr/bin/lsblk", "--nodeps", "--noheadings", "-o", "PKNAME", device]).strip()
        need(bool(re.fullmatch(r"[A-Za-z0-9_.-]+", parent)), "missing selected backing parent")
        disk=decode(command(["/usr/bin/lsblk","--json","--nodeps","-o","SERIAL,MODEL","/dev/"+parent]).encode())
        disk,=disk["blockdevices"]
        dev["serial"]=disk["serial"];dev["model"]=disk["model"]
    need(dev["uuid"] == expected["filesystem_uuid"] and dev["partuuid"] == expected["partition_uuid"]
         and dev["maj:min"] == row[2] and device_matches(expected["device_identity"],dev["serial"],dev["model"]),
         "owner-selected physical backing differs")
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        p = Path(unescape(line.split()[4]))
        need(not (Path(owner["state_path"]) in p.parents), "nested STATE mount")
        need(not (Path(owner["project_path"]) in p.parents and p != Path(owner["state_path"])),
             "nested Project mount")
    need(backing(owner["project_path"])[0] == project and backing(owner["state_path"])[0] == state,
         "Project or STATE changed")
    report=dict(backing=dict(project=project, state=state), mount_options=row[5],
                super_options=row[sep+3], device=dev, namespace=os.readlink("/proc/self/ns/mnt"))
    if host_state:
        report["physical_state_alias"]=check_host_state_alias(owner,state,row)
    return report


def inventory(roots, singles=(), aliases=None):
    result = {}
    aliases={} if aliases is None else aliases
    need(type(aliases) is dict,"invalid native alias selection")
    seen_aliases=set()
    for index,root in enumerate(roots):
        root = path(root)
        fd = directory(root, True)
        mid = mount_id(fd)
        os.close(fd)
        for folder, dirs, files in os.walk(root, followlinks=False):
            for name in sorted(dirs):
                p = Path(folder) / name
                d = directory(p, True)
                try:
                    need(mount_id(d) == mid, "nested runtime mount")
                finally:
                    os.close(d)
            for name in sorted(files):
                p = Path(folder) / name
                if p.is_symlink():
                    # Only explicitly selected native regular-file aliases;
                    # venv links, foreign directory links and unlisted
                    # aliases are not a supported installed closure.
                    need(index>0 and str(p) in aliases,"unselected native alias")
                    expected=aliases[str(p)];fields(expected,"link target")
                    before=p.lstat();target=path(expected["target"])
                    link=os.readlink(p)
                    need(before.st_uid==before.st_gid==0 and before.st_nlink==1
                         and link==expected["link"] and p.resolve(strict=True)==target
                         and target.is_file() and stamp(before)==stamp(p.lstat()),"native alias changed")
                    afd=directory(p.parent,True)
                    try:alias_mount=mount_id(afd)
                    finally:os.close(afd)
                    row=dict(path=str(p),sha256=sha(os.fsencode(link)),size=len(os.fsencode(link)),
                        inode=[before.st_dev,before.st_ino],uid=before.st_uid,gid=before.st_gid,
                        mode=stat.S_IMODE(before.st_mode),mtime_ns=before.st_mtime_ns,ctime_ns=before.st_ctime_ns,
                        mount_id=alias_mount,link_target=str(target))
                    seen_aliases.add(str(p))
                else:
                    _, row = read(p, content=False, native_bytecode=(index>0 and root.name=="python3.12" and p.suffix==".pyc" and p.parent.name=="__pycache__"))
                need(row["mount_id"] == mid and str(p) not in result, "runtime file mount or duplicate")
                result[str(p)] = row
    for p in singles:
        p = str(path(p))
        need(p not in result, "duplicate native runtime selection")
        result[p] = read(p, content=False)[1]
    # RPM may share identical optimization-level bytecode in the native
    # stdlib. Admit only complete, protected in-root inode groups; never
    # extend this exception to wheel payloads, evidence or external files.
    groups={}
    for name,row in result.items():
        if "native_link_count" in row:
            groups.setdefault(tuple(row["inode"]),[]).append(row)
    for rows in groups.values():
        need(all(r["native_link_count"]==len(rows) and
                 all(r[k]==rows[0][k] for k in ("sha256","size","mode","uid","gid","mtime_ns","ctime_ns","mount_id"))
                 for r in rows), "native bytecode hardlink closure incomplete or changed")
    need(seen_aliases==set(aliases) and all(row["link_target"] in result and "link_target" not in result[row["link_target"]]
         for row in result.values() if "link_target" in row),"native alias target absent from selected closure")
    return dict(sorted(result.items()))


def compare_inventory(observed, expected):
    need(type(expected) is dict and set(expected) == set(observed), "installed inventory incomplete or extra")
    for p, row in observed.items():
        fields(expected[p], "sha256 size mode")
        need(expected[p] == {k: row[k] for k in ("sha256", "size", "mode")},
             "installed bytes or mode differ: " + p)


def record_rows(raw):
    rows = {}
    for name, digest, size in csv.reader(io.StringIO(raw.decode("utf-8"))):
        need(name not in rows and name and not Path(name).is_absolute(), "duplicate or absolute RECORD")
        rows[name] = (digest, size)
    return rows


def record_hash(raw):
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def wheel_closure(prefix, site, wheels, measured, platlib=None):
    """Compare actual wheel payload with installed bytes, not installed RECORD alone."""
    prefix, site = path(prefix), path(site)
    purelib = site
    platlib = path(platlib) if platlib is not None else purelib
    sites = set((purelib, platlib))
    need(all(p.is_relative_to(prefix) for p in sites), "foreign site-packages")
    distributions = {}
    owned = set()
    for ref in wheels:
        raw, wheel = bound(ref)
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            members=[i for i in z.infolist() if not i.is_dir()]
            need(sum(i.file_size for i in members)<=LIMIT*8
                 and all(stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) for i in members), "unsafe wheel member type or size")
            names = [i.filename for i in members]
            need(len(names) == len(set(names)) and len(names) < 100000
                 and all(not Path(n).is_absolute() and ".." not in Path(n).parts for n in names),
                 "unsafe wheel members")
            record, = [n for n in names if n.endswith(".dist-info/RECORD")]
            dist = record.rsplit("/", 1)[0]
            need(dist not in distributions, "duplicate wheel distribution")
            rows = record_rows(z.read(record))
            need(set(rows) == set(names) and rows[record] == ("", ""), "wheel RECORD coverage")
            wheel_metadata = z.read(dist + '/WHEEL').decode('utf-8')
            flags = re.findall(r'^Root-Is-Purelib: (true|false)\s*
            installed = record_rows(installed_raw)
            for name, (digest, size) in installed.items():
                p = (site / name).resolve(strict=True)
                need(p.is_relative_to(prefix) and str(p) in measured and p not in owned,
                     "foreign or overlapping installed RECORD")
                owned.add(p)
                if name == record:
                    need(digest == size == "", "installed RECORD self hash")
                else:
                    row = measured[str(p)]
                    need(digest == "sha256=" + base64.urlsafe_b64encode(bytes.fromhex(row["sha256"])).decode().rstrip("=")
                         and size == str(row["size"]), "installed RECORD hash differs")
            for name in names:
                if name == record:
                    continue
                data = z.read(name)
                need(rows[name] == (record_hash(data), str(len(data))), "wheel RECORD hash differs")
                # Wheel spread phase: account for the exact installed
                # destination; never accept a relocated payload merely
                # because its digest appears somewhere in the venv.
                relative=name
                if name.startswith(dist.removesuffix(".dist-info")+".data/"):
                    _,scheme,tail=name.split("/",2)
                    need(scheme in ("purelib","platlib","data","scripts") and tail,
                         "unsupported relocated wheel scheme: "+scheme)
                    destination={"purelib":purelib,"platlib":platlib,"data":prefix,"scripts":prefix/"bin"}[scheme]/tail
                    relative=os.path.relpath(destination,site)
                    # pip rewrites the wheel's literal #!python placeholder
                    # to the exact final-prefix executable. No other byte
                    # substitution is admitted.
                    if scheme=="scripts" and data.startswith((b"#!python\n",b"#!pythonw\n")):
                        data=b"#!"+os.fsencode(prefix/"bin/python")+b"\n"+data.split(b"\n",1)[1]
                destination=(site/relative).resolve(strict=True)
                need(relative in installed and measured[str(destination)]["sha256"] == sha(data),
                     "installed wheel member differs: "+name)
            distributions[dist] = dict(wheel=wheel, record=installed_row, members=len(installed))
    found = [p.name for site in sites for p in site.glob("*.dist-info")]
    need(len(found)==len(distributions) and set(found)==set(distributions), "extra or missing installed distribution")
    for site in sites:
        for p in site.rglob("*"):
            if p.is_file():
                need(p in owned, "unowned installed module")
    need(len([d for d in distributions if d.startswith("zog-")]) == 1
         and not any(d.startswith(("image_build-", "box_control-", "root_control-", "build_record-", "host_install-"))
                     for d in distributions), "aggregate zog required, not component wheels")
    return distributions


def platform_site(prefix, site):
    # The protected inventory binds every file in the prefix; the isolated
    # interpreter must independently confirm this exact installation scheme.
    candidate = prefix/"lib64/python3.12/site-packages"
    need(not (prefix/"lib64").is_symlink(), "redundant library alias")
    if candidate.exists() or candidate.is_symlink():
        need(path(candidate)==candidate and candidate.is_dir(), "invalid platform site")
        return candidate
    return site


def runtime_layout(cfg, owner):
    prefix, interpreter, site = map(path, (cfg["prefix"], cfg["interpreter"], cfg["site"]))
    need(interpreter == prefix / "bin/python" and site.is_relative_to(prefix), "invalid selected runtime layout")
    # Protect the I/O boundary: never include Project, STATE or generation
    # payloads in the installed closure, nor allow a broad root scan.
    project=path(owner["project_path"])
    roots=[prefix,*map(path,cfg["native_roots"])]
    need(all(p!=Path("/") and not p.is_relative_to(project) and not project.is_relative_to(p)
             for p in roots) and all(p.name=="python3.12" for p in roots[1:]),"foreign runtime inventory root")
    need(all(not path(p).is_relative_to(project) for p in cfg["native_files"]), "runtime file in Project")
    return prefix,interpreter,site,roots


def base_identity(prefix, interpreter, measured, observation, roots):
    """Bind the configured copied base, not CPython's basename fallback."""
    raw, row = read(prefix/"pyvenv.cfg")
    need(row == measured[str(prefix/"pyvenv.cfg")], "venv configuration changed")
    values = {}
    for line in raw.decode("utf-8").splitlines():
        key, sep, value = line.partition("=")
        need(sep and key.strip() not in values, "invalid venv configuration")
        values[key.strip()] = value.strip()
    base = path(values.get("executable", ""))
    home = path(values.get("home", ""))
    need(base.parent == home and base.name == "python3.12"
         and not base.is_relative_to(prefix)
         and str(base) in measured
         and measured[str(base)]["sha256"] == measured[str(interpreter)]["sha256"]
         and values.get("include-system-site-packages") == "false"
         and observation["version"].split()[0] == values.get("version")
         and observation["kernel_executable"] == str(interpreter),
         "configured Python base identity differs")
    direct = decode(command([base,"-I","-B","-c",
        "import json,os,sys,sysconfig;print(json.dumps(dict(version=sys.version,soabi=sysconfig.get_config_var('SOABI'),base_prefix=sys.base_prefix,kernel_executable=os.readlink('/proc/self/exe'),stdlib=sysconfig.get_path('stdlib'),platstdlib=sysconfig.get_path('platstdlib'))))"]).encode())
    need(direct["kernel_executable"] == str(base)
         and all(direct[k] == observation[k] for k in ("version","soabi","base_prefix"))
         and direct["stdlib"] == observation["stdlib"]
         and Path(direct["stdlib"]).resolve() in roots[1:]
         and (Path(direct["platstdlib"]).resolve() in roots[1:] or
              (not Path(direct["platstdlib"]).exists() and not Path(direct["platstdlib"]).is_symlink())),
         "configured Python base runtime differs")
    return dict(configured_base=str(base), configuration=row, direct=direct,
                platstdlib_present=Path(direct["platstdlib"]).exists())


def runtime(cfg, owner, account_report):
    fields(cfg, "prefix interpreter site wheels inventory native_roots native_files native_aliases manifest sources source_receipt launcher")
    prefix,interpreter,site,roots=runtime_layout(cfg,owner)
    expected, _ = bound(cfg["inventory"])
    measured = inventory(roots,cfg["native_files"],cfg["native_aliases"])
    compare_inventory(measured, decode(expected))
    need("include-system-site-packages = false" in (prefix/"pyvenv.cfg").read_text().splitlines(),"system site-packages enabled")
    # No ambient import hook, editable source or stale bytecode.
    platlib=platform_site(prefix,site)
    sites={site,platlib}
    need(all(not list(p.glob("*.pth")) and not (p/"sitecustomize.py").exists()
         and not (p/"usercustomize.py").exists() for p in sites)
         and not any(p.endswith(".pyc") and any(Path(p).is_relative_to(q) for q in sites) for p in measured),
         "ambient import or bytecode")
    distributions = wheel_closure(prefix, site, cfg["wheels"], measured, platlib)
    manifest_raw, manifest_row = bound(cfg["manifest"])
    need(path(cfg["manifest"]["path"]) == site/"zog/_release_manifest.json", "foreign aggregate manifest")
    manifest = decode(manifest_raw)
    need(manifest["distribution"] == "zog", "not an aggregate manifest")
    revisions = {c["program"]:c["revision"] for c in manifest["components"]}
    need(len(revisions) == len(manifest["components"]) and revisions == cfg["sources"]
         and (compatible(revisions) or all(revisions.get(k) == v for k,v in FIXED.items())), "aggregate component revision differs")
    source_raw,source_row=bound(cfg["source_receipt"])
    source=decode(source_raw)
    fields(source,"schema kind aggregate_base overlays sources aggregate_wheel")
    need(source["schema"]==1 and source["kind"]=="zog-compiler-aggregate-source-v1"
         and source["aggregate_base"]["revision"]=="d47d86b363824c718d9c165124cb55bbed12e0f9"
         and all(set(r)=={"revision","tree"} and re.fullmatch("[0-9a-f]{40}",r["tree"])
                 for r in [source["aggregate_base"],*source["overlays"].values()])
         and source["sources"]==revisions and set(COMPATIBLE if compatible(revisions) else FIXED)<=set(source["overlays"])
         and all(source["overlays"][k]["revision"]==revisions[k] for k in source["overlays"])
         and source["aggregate_wheel"]==next(d["wheel"]["sha256"] for name,d in distributions.items() if name.startswith("zog-")),
         "aggregate source receipt differs")
    # Check ELF interpreter and dependency resolution of each ELF in selected
    # runtime, after exact independent byte comparison. Never execute a
    # caller-provided unverified ELF.
    elf = {}
    for name in measured:
        if "link_target" in measured[name]:continue
        with open(name, "rb") as f:
            if f.read(4) != b"\x7fELF":
                continue
        headers = command(["/usr/bin/readelf", "-lW", name])
        loader = re.findall(r"Requesting program interpreter: ([^\]]+)", headers)
        dynamic=command(["/usr/bin/readelf","-dW",name])
        dependencies=command(["/usr/bin/ldd",name]) if loader or "(NEEDED)" in dynamic else ""
        need("not found" not in dependencies, "unresolved ELF dependency")
        aliases = set(loader)
        for line in dependencies.splitlines():
            m = re.search(r"(?:=>\s*)?(/[^\s]+)\s+\(0x", line)
            if m:
                aliases.add(m[1])
        resolved = {alias: str(Path(alias).resolve(strict=True)) for alias in sorted(aliases)}
        need(all(v in measured for v in resolved.values()), "unmeasured ELF dependency")
        elf[name] = resolved
    need(str(interpreter) in elf, "selected interpreter is not ELF")
    launcher = path(cfg["launcher"])
    need(launcher == prefix/"bin/root-control" and str(launcher) in measured, "wrong selected daemon launcher")
    need(launcher.read_bytes().splitlines()[0] == b"#!" + os.fsencode(interpreter), "launcher interpreter differs")
    probe = r"""
import importlib,importlib.metadata as md,json,os,sys,sysconfig
from pathlib import Path
from zog.box_control.shared_builds import CLIENT_COMPLETE
from zog.root_control.shared_compilation import LIVE_ACTIVATION
from zog.root_control.shared_execution import CAPABILITY_COMPLETE
d=md.distribution('zog')
entries={e.name:e.value for e in d.entry_points if e.group=='console_scripts'}
assert entries['root-control']=='zog.root_control.daemon:main'
assert entries['image-build']=='zog.image_build.__main__:main'
assert entries['host-install-compiler-installation-inspect']=='zog.host_install.compiler_installation_evidence:main'
origins={}
for name in ('image_build','box_control','root_control','build_record','host_install','host_deploy'):
    module=importlib.import_module('zog.'+name)
    origins[name]=module.__file__
print(json.dumps(dict(prefix=sys.prefix,executable=sys.executable,base_executable=str(Path(sys._base_executable).resolve()),base_prefix=sys.base_prefix,version=sys.version,
    kernel_executable=os.readlink('/proc/self/exe'),stdlib=sysconfig.get_path('stdlib'),soabi=sysconfig.get_config_var('SOABI'),site=sysconfig.get_path('purelib'),platlib=sysconfig.get_path('platlib'),sys_path=sys.path,
    origins=origins,entry_points=entries,client_complete=CLIENT_COMPLETE,
    live_activation=LIVE_ACTIVATION,capability_complete=CAPABILITY_COMPLETE),sort_keys=True))
"""
    observation = decode(command([interpreter,"-I","-B","-c",probe]).encode())
    need(observation["prefix"] == str(prefix) and observation["executable"] == str(interpreter)
         and observation["site"] == str(site) and observation["version"].startswith("3.12.")
         and (observation["platlib"] == str(platlib) or
              (platlib==site and observation["platlib"]==str(prefix/"lib64/python3.12/site-packages")
               and not Path(observation["platlib"]).exists()))
         and all(v in measured for v in observation["origins"].values())
         and all(p and (any(Path(p).is_relative_to(q) for q in sites) or
                 any(Path(p).is_relative_to(root) for root in cfg["native_roots"]) or
                 (p.endswith(".zip") and not Path(p).exists())) for p in observation["sys_path"]),
         "installed interpreter/import closure differs")
    base_binding = base_identity(prefix, interpreter, measured, observation, roots)
    need(observation["client_complete"] is compatible(revisions) and observation["live_activation"] is False
         and observation["capability_complete"] is False, "unreviewed capability selection")
    # Verify the exact producer can actually import and use the installed
    # aggregate without root privileges or ambient source. This is not a
    # service launch or socket-peer authentication.
    a=account_report["project_owner"]
    producer=subprocess.run([interpreter,"-I","-B","-c",probe],user=a["uid"],group=a["gid"],
        extra_groups=[] if compatible(revisions) else a["supplementary"],cwd="/",env=ENV,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120,check=True)
    need(decode(producer.stdout)==observation,"selected producer installed import differs")
    need(command([interpreter,"-I","-B","-m","pip","--isolated","check"]).strip()
         == "No broken requirements found.", "dependency closure differs")
    need(inventory([prefix,*cfg["native_roots"]],cfg["native_files"],cfg["native_aliases"]) == measured, "runtime changed during probe")
    return dict(inventory=measured, distributions=distributions, manifest=manifest_row,
                sources=revisions, source_receipt=source_row, elf=elf, observation=observation, base_binding=base_binding, capability="client-capable" if compatible(revisions) else "off",
                producer_import="observed-under-selected-uid-gid",
                pip_check="No broken requirements found.")


def probe_peer(interpreter,sock,server_pid,peer,groups):
    """Explicit read-only transport observation, not a shared-opening grant.

    Pinned RootControlDaemon.serve captures SO_PEERCRED before decoding each
    request. Verify the actual selected nonroot process and the actual server
    PID on this connection. Ping success does not grant execution authority.
    """
    probe=r"""
import json,os,socket,struct,sys,time
from zog.box_control.root_protocol import encode,decode
uid,gid,pid=int(sys.argv[2]),int(sys.argv[3]),int(sys.argv[4])
assert os.getresuid()==(uid,uid,uid) and os.getresgid()==(gid,gid,gid)
assert os.readlink('/proc/self/ns/user')==sys.argv[5]
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
    conn.settimeout(5);conn.connect(sys.argv[1])
    observed=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
    assert observed==(pid,0,0)
    conn.sendall(encode({'operation':'ping'}))
    assert decode(conn,deadline=time.monotonic()+5)=={'ok':True}
print(json.dumps(dict(peer=[os.geteuid(),os.getegid()],server=list(observed),operation='ping',transport_only=True)))
"""
    ns=os.readlink("/proc/self/ns/user")
    need(ns==os.readlink("/proc/1/ns/user")==os.readlink(f"/proc/{server_pid}/ns/user"),"controller user namespace differs")
    result=subprocess.run([interpreter,"-I","-B","-c",probe,str(sock),str(peer[0]),str(peer[1]),str(server_pid),ns],
        user=peer[0],group=peer[1],extra_groups=groups,cwd="/",env=ENV,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,check=True)
    observed=decode(result.stdout)
    need(observed==dict(peer=list(peer),server=[server_pid,0,0],operation="ping",transport_only=True), "peer transport readback differs")
    return observed


def probe_shared_mode(interpreter,sock,server_pid,peer,project):
    """Prove the running dispatcher reached enabled mode, not only disk config.

    Both an exact no-grant refusal and the exact shared capability response
    establish the same mode observation. The grant remains separately owned.
    """
    program=r"""
import json,os,socket,struct,sys,time
from zog.box_control.root_protocol import encode,decode
from zog.box_control.shared_protocol import CAPABILITIES
uid,gid,pid=int(sys.argv[2]),int(sys.argv[3]),int(sys.argv[4])
assert os.getresuid()==(uid,uid,uid) and os.getresgid()==(gid,gid,gid)
assert not os.getgroups()
assert os.readlink('/proc/self/ns/user')==sys.argv[6]
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
    s.settimeout(5);s.connect(sys.argv[1])
    assert struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))==(pid,0,0)
    s.sendall(encode(dict(operation='shared_compilation_capabilities',
        project_root=sys.argv[5],shared_contract='zog-shared-compilation-v1')))
    r=decode(s,deadline=time.monotonic()+5)
assert r=={'ok':True,'result':CAPABILITIES} or (r.get('ok') is False and r.get('error')=='no selected shared Project/peer grant'),r
print(json.dumps(dict(mode='enabled-dispatch-observed',grant_authorized=False)))
"""
    ns=os.readlink("/proc/self/ns/user")
    need(ns==os.readlink("/proc/1/ns/user")==os.readlink(f"/proc/{server_pid}/ns/user"),"controller user namespace differs")
    result=subprocess.run([interpreter,"-I","-B","-c",program,str(sock),str(peer[0]),str(peer[1]),str(server_pid),str(project),ns],
        user=peer[0],group=peer[1],extra_groups=[],cwd="/",env=ENV,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,check=True)
    observed=decode(result.stdout)
    need(observed==dict(mode="enabled-dispatch-observed",grant_authorized=False),"active shared mode differs")
    return observed


def manager(cfg, runtime_cfg, measured, peer, groups, project=None):
    fields(cfg, "unit files expected_sha256 parser socket shared_config expected_state process_argv_sha256 journal_enabled peer_probe")
    need(type(cfg["peer_probe"]) is bool and type(cfg["journal_enabled"]) is bool,"explicit boolean service observations required")
    need(re.fullmatch(r"[A-Za-z0-9_.@-]+\.service", cfg["unit"]), "invalid service name")
    # Reuse the reviewed independent parser, loaded only after its selected
    # installed bytes and the runtime have been independently measured.
    parser_raw, parser_row = bound(cfg["parser"])
    parser_module="zog/host_install/compiler_systemd_command_identity.py" if compatible(runtime_cfg["sources"]) else "zog/host_deploy/fonts_systemd_command_identity.py"
    need(path(cfg["parser"]["path"])==path(runtime_cfg["site"])/parser_module
         and measured.get(parser_row["path"])==parser_row, "foreign manager parser")
    import importlib.util
    spec = importlib.util.spec_from_file_location("_reviewed_manager_parser", parser_row["path"])
    parser = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(parser)
    need(Path("/proc/1/comm").read_text().strip() == "systemd", "actual systemd PID1 required")
    need(command(["/usr/bin/systemctl", "--version"]).splitlines()[0].split()[1] == "252"
         and command(["/usr/bin/systemctl","show","--property=Version","--value"]).strip().split(".",1)[0]=="252", "systemd 252 required")
    stable_keys = ("FragmentPath","DropInPaths","ExecStart","ExecStartPre","User","Group",
                   "SupplementaryGroups","WorkingDirectory","EnvironmentFiles","Environment",
                   "ExecStartPost","ExecStop","ExecStopPost","ProtectSystem","ReadWritePaths",
                   "PrivateMounts","PrivateNetwork","NoNewPrivileges","CapabilityBoundingSet",
                   "MemoryMax","TasksMax","UnitFileState","LoadState")
    volatile = ("ActiveState","SubState","MainPID","ControlPID","InvocationID","Job","NeedDaemonReload","ControlGroup")
    keys = stable_keys + volatile
    result = command(["/usr/bin/systemctl","--no-pager","--all","show",
                      "--property="+",".join(keys),cfg["unit"]])
    raw = dict(l.split("=",1) for l in result.splitlines())
    need(set(raw) == set(keys), "incomplete manager evidence")
    need(raw["LoadState"] == "loaded" and raw["NeedDaemonReload"] == "no"
         and raw["ControlPID"] == "0" and raw["Job"] in ("","0"), "service change or job pending")
    # Unsupported extra hooks refuse, rather than treat volatile text as stable.
    need(all(not raw[k] for k in ("ExecStartPost","ExecStop","ExecStopPost")), "unsupported extra service hooks")
    stable, _ = parser.normalize_effective({k:raw[k] for k in stable_keys}, stable_keys)
    need(sha(canonical(stable)) == hexdigest(cfg["expected_sha256"]), "effective service selection differs")
    # Initial closed environment contract: no unknown environment files or
    # command hooks. The exact socket and journal selection must agree with
    # the loaded service, not merely match a self-consistent digest.
    need(not stable["EnvironmentFiles"],"unsupported environment file in controller unit")
    env={}
    for setting in shlex.split(stable["Environment"]):
        k,sep,v=setting.partition("=")
        need(sep and k not in env and k in {"ROOT_CONTROL_SOCKET","ROOT_CONTROL_SOCKET_GID","ROOT_CONTROL_JOURNAL_BARRIER"},
             "unsupported controller service environment")
        env[k]=v
    need(env.get("ROOT_CONTROL_SOCKET","/run/zog/root-control.sock")==cfg["socket"]
         and env.get("ROOT_CONTROL_SOCKET_GID")==str(peer[1])
         and (env.get("ROOT_CONTROL_JOURNAL_BARRIER")=="1")==cfg["journal_enabled"],"controller socket/journal environment differs")
    files = [bound(ref) for ref in cfg["files"]]
    expected_paths = [raw["FragmentPath"], *raw["DropInPaths"].split()]
    need([row["path"] for _,row in files] == expected_paths, "loaded fragment/drop-in selection differs")
    parser.verify_composed(files[0][0],[body for body,_ in files[1:]],stable)
    need(not stable["ExecStartPre"],"initial controller profile does not admit prestart hooks")
    # An isolated manager launch is required; the installed console wrapper
    # is still audited, but a plain wrapper invocation is not an isolated
    # interpreter launch. No service is modified to achieve this.
    cmd=stable["ExecStart"][0]
    expected=[runtime_cfg["interpreter"],"-I","-B","-m","zog.root_control.daemon"]
    need(cmd["path"]==expected[0] and shlex.split(cmd["argv"])==expected
         and cmd["flags"]=={"ignore_errors":"no","flags":""}, "loaded daemon launcher differs or is not isolated")
    shared, shared_row = bound(cfg["shared_config"])
    mode=decode(shared).get("mode")
    need(shared_row["path"] == "/etc/zog/shared-execution.json" and shared_row["mode"]==0o600
         and decode(shared) == {"schema":"zog-shared-startup-v1","mode":mode}
         and (mode=="recovery" or mode=="enabled" and compatible(runtime_cfg["sources"]) and cfg["journal_enabled"]), "unsupported selected shared mode")
    # Do not output service environment or argv; expected digest binds them.
    process = dict(state=raw["ActiveState"], substate=raw["SubState"], pid=int(raw["MainPID"]),
                   invocation=raw["InvocationID"], cgroup=raw["ControlGroup"])
    sock = path(cfg["socket"])
    need(process["state"]==cfg["expected_state"],"selected service activation changed")
    if process["state"] == "inactive":
        need(process["pid"] == 0 and process["substate"] == "dead" and not sock.exists()
             and cfg["process_argv_sha256"] is None and cfg["peer_probe"] is False,
             "inactive service has process or socket")
        process["runtime"]="inactive-not-observed"
    else:
        need(process["state"] == "active" and process["substate"] == "running" and process["pid"] > 1,
             "unsupported service state")
        p=Path("/proc")/str(process["pid"])
        need(str((p/"exe").resolve(strict=True)) == runtime_cfg["interpreter"], "active executable differs")
        status = dict(line.split(":",1) for line in (p/"status").read_text().splitlines() if ":" in line)
        need("0::"+process["cgroup"] in (p/"cgroup").read_text().splitlines(),"active manager cgroup differs")
        # Never emit raw process environment. Reject path/import/loader
        # overrides rather than treat an otherwise matching executable as
        # the selected runtime.
        process_env=dict(v.split(b"=",1) for v in (p/"environ").read_bytes().split(b"\0") if b"=" in v)
        need(not any(k.startswith((b"PYTHON",b"LD_")) for k in process_env), "ambient active runtime environment")
        need(all(process_env.get(k.encode())==v.encode() for k,v in env.items()),"active controller environment differs")
        need(status["Uid"].split() == status["Gid"].split() == ["0"]*4, "daemon identity differs")
        exe_stat=(p/"exe").stat()
        need([exe_stat.st_dev,exe_stat.st_ino]==measured[runtime_cfg["interpreter"]]["inode"]
             and sha((p/"cmdline").read_bytes())==hexdigest(cfg["process_argv_sha256"]), "active interpreter inode/argv differs")
        mapped={}
        for line in (p/"maps").read_text().splitlines():
            parts=line.split(None,5)
            if len(parts)<6 or not parts[5].startswith("/"):
                continue
            name=parts[5]
            need(not name.endswith(" (deleted)"),"active mapping deleted")
            real=str(Path(name).resolve(strict=True))
            # Require every file mapping in the selected closure, including
            # non-executable portions of loaded libraries.
            need(real in measured and int(parts[4])==measured[real]["inode"][1], "unmeasured active file mapping")
            dev=parts[3].split(":")
            need(os.makedev(int(dev[0],16),int(dev[1],16))==measured[real]["inode"][0],"active mapping device differs")
            mapped[name]=real
        process.update(mapped=dict(sorted(mapped.items())),starttime=(p/"stat").read_text().rsplit(")",1)[1].split()[19],
                       mount_namespace=os.readlink(p/"ns/mnt"),
                       executable=read(runtime_cfg["interpreter"],content=False)[1])
        need(process["mount_namespace"] == os.readlink("/proc/1/ns/mnt") == os.readlink("/proc/self/ns/mnt"),
             "controller mount namespace differs")
        st=sock.lstat()
        need(stat.S_ISSOCK(st.st_mode) and st.st_uid==0, "foreign controller socket")
        access(sock,peer,2)
        for parent in sock.parents:access(parent,peer,1)
        matches=[l.split() for l in Path("/proc/net/unix").read_text().splitlines()[1:] if l.split()[-1]==str(sock)]
        need(len(matches)==1 and matches[0][3]=="00010000", "missing unique listening socket")
        sockid=matches[0][6]
        need(any(os.readlink(fd)=="socket:["+sockid+"]" for fd in (p/"fd").iterdir()), "socket not held by selected process")
        process.update(socket=dict(path=str(sock),inode=[st.st_dev,st.st_ino],uid=st.st_uid,gid=st.st_gid,
                                   mode=stat.S_IMODE(st.st_mode),kernel_inode=sockid),
                       runtime="active-manager-observed")
    transport=None
    live_shared=None
    if cfg["peer_probe"]:
        need(process["runtime"]=="active-manager-observed","peer probe requires active manager-observed service")
        transport=probe_peer(runtime_cfg["interpreter"],sock,process["pid"],peer,[] if compatible(runtime_cfg["sources"]) else groups)
    if mode=="enabled" and process["runtime"]=="active-manager-observed":
        need(transport is not None and project is not None,"active enabled mode requires selected peer observation")
        live_shared=probe_shared_mode(runtime_cfg["interpreter"],sock,process["pid"],peer,project)
    protected_dirs={}
    for p in (Path("/var/lib/zog/shared-build-resources"),Path("/var/lib/zog/shared-build-approvals")):
        fd=directory(p,True)
        try:
            st=os.fstat(fd)
            need(stat.S_IMODE(st.st_mode)==0o700,"shared protected directory mode differs")
            protected_dirs[str(p)]=dict(inode=[st.st_dev,st.st_ino],mount_id=mount_id(fd))
        finally:os.close(fd)
    return dict(unit=cfg["unit"],systemd=252,effective_sha256=sha(canonical(stable)),files=[r for _,r in files],
                protected_dirs=protected_dirs,journal_enabled=cfg["journal_enabled"],shared_mode=mode,live_shared=live_shared,
                parser=parser_row,shared_config=shared_row,process=process,
                authenticated_controller_peer="transport-only" if transport is not None else "not-observed",
                transport_peer=transport,execution_peer_authorized=False)


def journal(cfg, rt, sv, runtime_cfg):
    fields(cfg,"helper source build_receipt")
    _, row=bound(cfg["helper"])
    need(row["path"]=="/usr/libexec/zog/journal-wait" and row["mode"]&0o111, "wrong journal helper")
    _, source=bound(cfg["source"])
    need(source["path"]==str(path(runtime_cfg["site"])/"zog/root_control/native/journal-wait.c")
         and rt["inventory"].get(source["path"])==source,"installed journal helper source differs")
    raw, receipt=bound(cfg["build_receipt"])
    r=decode(raw)
    need(r==dict(schema=1,source_sha256=source["sha256"],executable_sha256=row["sha256"],
                 root_control_revision=runtime_cfg["sources"]["root-control"]), "journal build receipt differs")
    elf=command(["/usr/bin/readelf","-lW",row["path"]])
    need("INTERP" not in elf and "LOAD" in elf, "journal helper not static ELF")
    arch=command(["/usr/bin/readelf","-hW",row["path"]])
    machine={"x86_64":"Advanced Micro Devices X86-64","aarch64":"AArch64"}.get(platform.machine())
    need(machine is not None and any(l.split(":",1)[1].strip()==machine for l in arch.splitlines() if "Machine:" in l),"journal helper architecture differs")
    broker=Path("/run/zog-journal-broker/socket")
    broker_state=Path("/var/lib/zog/journal-barriers")
    observed={"status":"not-running"}
    if sv["process"]["runtime"]=="active-manager-observed" and sv["journal_enabled"]:
        fd=directory(broker_state,True)
        try:st=os.fstat(fd);observed["directory_inode"]=[st.st_dev,st.st_ino]
        finally:os.close(fd)
        st=broker.lstat();need(stat.S_ISSOCK(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o666,"journal broker socket differs")
        matches=[l.split() for l in Path("/proc/net/unix").read_text().splitlines()[1:] if l.split()[-1]==str(broker)]
        need(len(matches)==1 and matches[0][3]=="00010000","journal listener missing")
        pid=sv["process"]["pid"]
        need(any(os.readlink(fd)=="socket:["+matches[0][6]+"]" for fd in (Path("/proc")/str(pid)/"fd").iterdir()),"journal listener not held by daemon")
        observed.update(status="active-manager-observed",socket_inode=[st.st_dev,st.st_ino],kernel_inode=matches[0][6])
    else:need(not broker.exists() and not broker.is_symlink(),"unexpected journal broker socket")
    supported=False
    first,second=socket.socketpair()
    with first,second:
        # Local ephemeral socket, no controller RPC, no service action.
        try:
            pidfd=first.getsockopt(socket.SOL_SOCKET,77)
            os.close(pidfd);supported=True
        except OSError:pass
    return dict(helper=row,source=source,build_receipt=receipt,static=True,peer_pidfd_supported=supported,broker=observed)


def identity(cfg, selection, interpreter):
    fields(cfg,"record host_reference state_reference")
    raw, row=bound(cfg["record"])
    record=decode(raw)
    # Use canonical Host-install installed record and same-boot identity
    # projection, not arbitrary fixture or source-transfer identities.
    from .state_inspect import inspect_live
    from .state_initialize import authorization, receipt_valid
    from .state_contract import digest
    need(row["path"]=="/etc/zog/host-install/installation.json", "unsupported installation record")
    projection, projection_row=bound(cfg["host_reference"])
    need(projection_row["path"]=="/run/host-install/identity-consumed.json", "unsupported identity projection")
    p=decode(projection)
    fields(p,"schema kind boot_id bootstrap_sha256 marker_sha256 receipt control_authorized transport_enabled")
    with inspect_live() as c:
        b=c.bundle
        need(record==b["installation"] and record["installation_id"]==selection["installation_id"]
             and p["schema"]==1 and p["kind"]=="zog-host-identity-projection" and p["boot_id"]==boot()
             and p["bootstrap_sha256"]==digest(b["bootstrap"]) and p["marker_sha256"]==digest(b["marker"]),
             "installed identity projection differs")
        receipt_valid(p["receipt"],authorization(b))
        init=b["bootstrap"]["initialization"]
        # No derivation of a Host UUID from EC2, fingerprint or install ID.
        need(init["expected_host_uuid"]==selection["host_id"] and
             init["expected_fingerprint"]==p["receipt"]["fingerprint"], "independent Host UUID/fingerprint not bound")
        state_raw,state_row=bound(cfg["state_reference"])
        # Owner-selected protected association of compiler Project STATE and
        # canonical installed Host STATE, separate from transfer provenance.
        need(decode(state_raw)==dict(schema=1,installation_id=selection["installation_id"],
             state_volume_id=b["bootstrap"]["state"]["state_volume_id"],
             owner_selection=selection["owner_selection"]), "compiler/Host STATE association differs")
        # Use the independently consumed public receipt to read the actual
        # original key under its already installed service account, without
        # running the mutating identity worker or exporting key material.
        identity_path=b["bootstrap"]["state"]["identity_directory"]
        probe="import json,sys;from zog.host_identify.initialization import load_existing;from zog.host_identify.signatures import fingerprint;print(fingerprint(load_existing(sys.argv[1],json.loads(sys.argv[2])).public_key()))"
        key_report=subprocess.run([interpreter,"-I","-B","-c",probe,identity_path,json.dumps(p["receipt"])],
            user=970,group=970,extra_groups=[972,973],env=ENV,cwd="/",stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=True)
        need(key_report.stdout.decode().strip()==p["receipt"]["fingerprint"],"actual consumed identity differs")
        c.recheck()
    return dict(path=row["path"],sha256=row["sha256"],record_id=record["record_id"],
                host_identity_reference=projection_row["path"],host_public_fingerprint=p["receipt"]["fingerprint"],
                state_identity_reference=state_row["path"]), dict(record=row,projection=projection_row,state=state_row)


def current_installation(selection, selected_digest):
    p=path(selection["current_installation"])
    need(p.name=="current-installation.json" and not p.is_relative_to(path(selection["owner_selection"]["project_path"])), "foreign current installation path")
    raw,row=read(p)
    need(decode(raw)==dict(schema=1,kind="zog-compiler-current-installation-v1",phase="current",
        host_id=selection["host_id"],installation_id=selection["installation_id"],project_id=selection["project_id"],
        boot_id=boot(),epoch=selection["epoch"],selection_sha256=selected_digest),"current installation withdrawn or changed")
    return row


def configured_runner_observation(selection, account):
    """Construct the actual installed PR50 runner under PR71 credentials.

    Read-only: no build, controller command, lock acquisition or STATE
    initialization. The selected provenance/controller bytes are already
    independently bound and the actual numeric owner is not substituted.
    """
    program=r"""
import json,os,sys
from pathlib import Path
from zog.image_build.configuration import configured_runner
from zog.image_build.portable_authority import protected_bytes
assert os.getresuid()==(int(sys.argv[3]),)*3
assert os.getresgid()==(int(sys.argv[4]),)*3 and not os.getgroups()
raw=json.loads(protected_bytes(sys.argv[1]))
runner=configured_runner(sys.argv[1],sys.argv[2])
control=runner.execute.control
control.project.require_state_allowed()
assert str(control.project.path)==raw['project_root']
assert str(control.project.state_dir)==sys.argv[2]
assert str(control.systemd_transport.socket_path)==raw['socket_path']
assert runner.timeout==raw['execution_timeout_seconds']
print(json.dumps(dict(project=str(control.project.path),state=str(control.project.state_dir),
    socket=str(control.systemd_transport.socket_path),peer=[os.geteuid(),os.getegid()],
    timeout=runner.timeout,controller=runner.execute.configuration()),sort_keys=True))
"""
    owner=selection["owner_selection"]
    result=subprocess.run([selection["runtime"]["interpreter"],"-I","-B","-c",program,
         selection["configs"]["controller"]["path"],owner["state_path"],str(account["uid"]),str(account["gid"])],
         user=account["uid"],group=account["gid"],extra_groups=[],env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},
         cwd="/",stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=True)
    observed=decode(result.stdout)
    need(observed["project"]==owner["project_path"] and observed["state"]==owner["state_path"]
         and observed["peer"]==owner["controller_peer"] and observed["socket"]==selection["services"]["socket"],
         "configured installed producer route differs")
    return observed


def current_response(observed):
    """Exact PR71 direct verifier response; never project a recovery PASS
    into active execution admission. Detailed mode and capability facts
    remain in the immutable seven reports and are reobserved before here.
    """
    svc=observed["services"]
    state=svc["process"]["runtime"]
    peer=svc.get("authenticated_controller_peer","not-observed")
    if state=="active-manager-observed":
        need(svc.get("shared_mode")=="enabled"
             and observed["runtime"].get("capability")=="client-capable"
             and svc.get("live_shared")==dict(mode="enabled-dispatch-observed",grant_authorized=False)
             and peer=="transport-only"
             and observed["journal"].get("broker",{}).get("status")=="active-manager-observed"
             and observed["journal"].get("peer_pidfd_supported") is True,
             "native enabled manager/journal/transport evidence required")
    else:
        need(state=="inactive-not-observed" and peer=="not-observed","unsupported service observation")
    return dict(status="current-installation-observation",service=state,
        authenticated_controller_peer=peer,execution_authorized=False,
        grant_authorized=False,native_compiler_accepted=False)


def observe(selection, selected_digest):
    fields(selection,"schema kind host_id installation_id project_id owner_selection runtime services journal identity fence configs current_installation epoch")
    need(selection["schema"]==1 and selection["kind"]==SELECTION, "foreign selection")
    for key in ("host_id","installation_id","project_id"):
        need(type(selection[key]) is str and 0<len(selection[key])<=256, "missing independent identity")
    owner=selection["owner_selection"]
    fields(owner,"project_path project_owner state_path state_backing controller_peer")
    need(os.geteuid()==os.getegid()==0, "trusted local root observer required")
    need(type(selection["epoch"]) is str and bool(re.fullmatch("[0-9a-f]{32}",selection["epoch"])),"explicit installation epoch required")
    initial_boot=boot()
    current=current_installation(selection,selected_digest)
    fence_raw,fence_row=bound(selection["fence"])
    fence=decode(fence_raw)
    fields(fence,"schema kind host_id project_id boot_id expires_at authority writer_exclusion")
    need(fence["schema"]==1 and fence["kind"]=="zog-compiler-observation-fence-v1"
         and fence["host_id"]==selection["host_id"] and fence["project_id"]==selection["project_id"]
         and fence["boot_id"]==initial_boot and type(fence["expires_at"]) is int
         and time.time()<fence["expires_at"] and bool(fence["authority"]) and fence["writer_exclusion"] is True,
         "external observation fence missing or expired")
    # The file records a trusted external decision. It does not itself fence.
    fields(selection["configs"],"provenance controller")
    prov_raw,prov=bound(selection["configs"]["provenance"])
    ctrl_raw,ctrl=bound(selection["configs"]["controller"])
    p,c=decode(prov_raw),decode(ctrl_raw)
    need([p["host_id"],p["project_id"]]==[selection["host_id"],selection["project_id"]]
         and c["project_root"]==owner["project_path"] and c["socket_path"]==selection["services"]["socket"],
         "selected producer/controller configuration differs")
    a=accounts(owner)
    st=storage(owner)
    for ref in selection["configs"].values():
        config_path=path(ref["path"])
        access(config_path,pair(owner["project_owner"]),4)
        for parent in config_path.parents:access(parent,pair(owner["project_owner"]),1)
    rt=runtime(selection["runtime"],owner,a)
    if compatible(selection["runtime"]["sources"]):
        rt["configured_runner"]=configured_runner_observation(selection, a["project_owner"])
    sv=manager(selection["services"],selection["runtime"],rt["inventory"],pair(owner["controller_peer"]),a["controller_peer"]["supplementary"],owner["project_path"])
    j=journal(selection["journal"],rt,sv,selection["runtime"])
    ir,ident=identity(selection["identity"],selection,selection["runtime"]["interpreter"])
    need(boot()==initial_boot and accounts(owner)==a and storage(owner)==st
         and manager(selection["services"],selection["runtime"],rt["inventory"],pair(owner["controller_peer"]),a["controller_peer"]["supplementary"],owner["project_path"])==sv
         and bound(selection["fence"])[1]==fence_row and time.time()<fence["expires_at"]
         and current_installation(selection,selected_digest)==current
         and bound(selection["configs"]["provenance"])[1]==prov
         and bound(selection["configs"]["controller"])[1]==ctrl, "observation changed")
    return initial_boot,ir,st["backing"],dict(accounts=a,storage=st,runtime=rt,services=sv,journal=j,
             identity=ident,fence=dict(reference=fence_row,current_installation=current,external_fence_required=True,
                                      provenance=prov,controller=ctrl))


def load_selection(ref):
    raw,_=bound(ref)
    return decode(raw)


def report_body(role,data,s,selection_sha,b):
    return dict(schema=1,kind="zog-compiler-installation-"+role+"-v1",
                host_id=s["host_id"],installation_id=s["installation_id"],project_id=s["project_id"],
                selection_sha256=selection_sha,boot_id=b,observation=data)


def write_new(folder,name,raw,mode):
    fd=os.open(folder/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    with os.fdopen(fd,"wb") as f:
        f.write(raw)
        f.flush()
        os.fchmod(f.fileno(),mode)
        os.fsync(f.fileno())


def sync(p):
    fd=directory(p,True)
    try:os.fsync(fd)
    finally:os.close(fd)


def publish_noreplace(temp,dest):
    # Linux renameat2(RENAME_NOREPLACE), no check-then-replace fallback.
    libc=ctypes.CDLL(None,use_errno=True)
    ret=libc.renameat2(-100,os.fsencode(temp),-100,os.fsencode(dest),1)
    if ret!=0:
        raise OSError(ctypes.get_errno(),"protected evidence publication refused")


def collect(ref, dest):
    s=load_selection(ref)
    dest=path(dest)
    fd=directory(dest.parent,True);os.close(fd)
    need(not dest.exists() and not dest.is_symlink(), "evidence destination already exists")
    need(not dest.is_relative_to(path(s["owner_selection"]["project_path"])), "evidence inside Project")
    for parent in dest.parents:access(parent,pair(s["owner_selection"]["project_owner"]),1)
    b,ir,backs,reports=observe(s,ref["sha256"])
    temp=dest.parent/(".installation-evidence-"+uuid.uuid4().hex)
    temp.mkdir(mode=0o700)
    refs={}
    for role in ROLES:
        body=canonical(report_body(role,reports[role],s,ref["sha256"],b))
        name=role+".json"
        write_new(temp,name,body,0o400)
        refs[role]=dict(path=str(dest/name),sha256=sha(body),size=len(body))
    summary=dict(schema=1,kind=KIND,host_id=s["host_id"],installation_id=s["installation_id"],
                 project_id=s["project_id"],purpose="ordinary-compiler-input",observed_at=int(time.time()),
                 boot_id=b,architecture=platform.machine(),selection_sha256=ref["sha256"],
                 owner_selection=s["owner_selection"],installation_record=ir,backing=backs,
                 reports=refs,result="observed-matches-selected-installation",execution_authorized=False,
                 grant_authorized=False,native_compiler_accepted=False)
    raw=canonical(summary)
    need(len(raw)<=SUMMARY_LIMIT,"summary too large")
    write_new(temp,"summary.json",raw,0o444)
    # Root-owned reports stay private; Image-build can read summary only.
    temp.chmod(0o755)
    sync(temp)
    need(load_selection(ref)==s and boot()==b,"selection changed before publication")
    # Recheck the exact current installation just before publishing; no
    # stale pointer may be substituted between the observation and output.
    need(current_installation(s,ref["sha256"])==reports["fence"]["current_installation"],"current selection changed before publication")
    publish_noreplace(temp,dest)
    sync(dest.parent)
    return dict(identity=s["installation_id"],evidence_path=str(dest/"summary.json"),evidence_sha256=sha(raw))


def verify(ref,descriptor):
    fields(descriptor,"identity evidence_path evidence_sha256")
    s=load_selection(ref)
    raw,_=bound(dict(path=descriptor["evidence_path"],sha256=descriptor["evidence_sha256"]),limit=SUMMARY_LIMIT)
    summary=decode(raw)
    summary_path=path(descriptor["evidence_path"])
    access(summary_path,pair(s["owner_selection"]["project_owner"]),4)
    for parent in summary_path.parents:access(parent,pair(s["owner_selection"]["project_owner"]),1)
    fields(summary,"schema kind host_id installation_id project_id purpose observed_at boot_id architecture selection_sha256 owner_selection installation_record backing reports result execution_authorized grant_authorized native_compiler_accepted")
    need(summary["schema"]==1 and summary["kind"]==KIND and summary["purpose"]=="ordinary-compiler-input"
         and summary["result"]=="observed-matches-selected-installation" and summary["architecture"]==platform.machine()
         and summary["boot_id"]==boot() and summary["selection_sha256"]==ref["sha256"]
         and summary["owner_selection"]==s["owner_selection"] and summary["installation_id"]==descriptor["identity"]
         and all(summary[k]==s[k] for k in ("host_id","installation_id","project_id"))
         and all(summary[k] is False for k in ("execution_authorized","grant_authorized","native_compiler_accepted")),
         "stale or foreign installation summary")
    need(type(summary["observed_at"]) is int and 0<=summary["observed_at"]<=int(time.time())
         and set(summary["reports"])==set(ROLES), "incomplete or invalid reports")
    saved={}
    for role,r in summary["reports"].items():
        fields(r,"path sha256 size")
        need(path(r["path"])==path(descriptor["evidence_path"]).parent/(role+".json"), "foreign report path")
        body,_=bound(dict(path=r["path"],sha256=r["sha256"]))
        need(len(body)==r["size"],"report size differs")
        report=decode(body)
        need(report==report_body(role,report["observation"],s,ref["sha256"],summary["boot_id"]),
             "report binding differs")
        saved[role]=report["observation"]
    b,ir,backs,observed=observe(s,ref["sha256"])
    need(b==summary["boot_id"] and ir==summary["installation_record"] and backs==summary["backing"]
         and observed==saved, "stale installed runtime, service, account or backing")
    need(bound(dict(path=descriptor["evidence_path"],sha256=descriptor["evidence_sha256"]),limit=SUMMARY_LIMIT)[0]==raw
         and load_selection(ref)==s and current_installation(s,ref["sha256"])==saved["fence"]["current_installation"],
         "summary or selected installation changed")
    return current_response(observed)


def inventory_candidate(ref,dest):
    """Propose exact installed inventory, not independent approval."""
    need(os.geteuid()==os.getegid()==0,"trusted root observer required")
    request=load_selection(ref)
    fields(request,"schema kind owner_selection runtime")
    need(request["schema"]==1 and request["kind"]=="zog-compiler-runtime-inventory-request-v1","foreign inventory request")
    cfg=request["runtime"]
    fields(cfg,"prefix interpreter site wheels native_roots native_files native_aliases")
    prefix,_,site,roots=runtime_layout(cfg,request["owner_selection"])
    dest=path(dest);fd=directory(dest.parent,True);os.close(fd)
    need(not dest.exists() and not dest.is_symlink() and not dest.is_relative_to(path(request["owner_selection"]["project_path"])),"foreign inventory output")
    measured=inventory(roots,cfg["native_files"],cfg["native_aliases"])
    platlib=platform_site(prefix,site)
    distributions=wheel_closure(prefix,site,cfg["wheels"],measured,platlib)
    need(inventory(roots,cfg["native_files"],cfg["native_aliases"])==measured and load_selection(ref)==request,"inventory observation changed")
    temp=dest.parent/(".runtime-inventory-"+uuid.uuid4().hex);temp.mkdir(mode=0o700)
    raw=canonical({name:{k:row[k] for k in ("sha256","size","mode")} for name,row in measured.items()})
    write_new(temp,"inventory.json",raw,0o400)
    write_new(temp,"inventory-readback.json",canonical(dict(schema=1,status="candidate-not-approved",
        selection_sha256=ref["sha256"],inventory=measured,distributions=distributions)),0o400)
    sync(temp);publish_noreplace(temp,dest);sync(dest.parent)
    return dict(status="candidate-not-approved",inventory=dict(path=str(dest/"inventory.json"),sha256=sha(raw)),
                execution_authorized=False)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selection",required=True)
    parser.add_argument("--expected-selection-sha256",required=True)
    sub=parser.add_subparsers(dest="operation",required=True)
    c=sub.add_parser("collect");c.add_argument("--report-dir",required=True)
    i=sub.add_parser("inventory-candidate");i.add_argument("--report-dir",required=True)
    v=sub.add_parser("verify")
    v.add_argument("--descriptor",required=True)
    v.add_argument("--expected-descriptor-sha256",required=True)
    a=parser.parse_args(argv)
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,"use python -I -B")
    ref=dict(path=a.selection,sha256=a.expected_selection_sha256)
    try:
        if a.operation=="collect":
            result=collect(ref,a.report_dir)
        elif a.operation=="inventory-candidate":
            result=inventory_candidate(ref,a.report_dir)
        else:
            raw,_=bound(dict(path=a.descriptor,sha256=a.expected_descriptor_sha256))
            result=verify(ref,decode(raw))
        print(json.dumps(result,sort_keys=True))
    except (Hold,OSError,ValueError,KeyError,TypeError,ImportError,subprocess.SubprocessError):
        # No environment, secret-bearing command line or key bytes in output.
        # Emit the fixed incompatibility reason where safe; do not expose
        # arbitrary external command errors or secret-bearing values.
        error=sys.exc_info()[1]
        safe={"selected peer differs from in-process producer; no supported peer substitution",
              "nonroot Box-control Project outside selected account home",
              "explicit nonroot UID:GID pair required","numeric account reverse mapping differs",
              "duplicate or incomplete account enumeration","NSS enumeration not proven for non-files account source",
              "selected Project owner differs","selected service activation changed","unreviewed capability selection",
              "external observation fence missing or expired","native enabled manager/journal/transport evidence required",
              "select a separate compiler directory on physical /state, not the protected Host STATE root",
              "selected compiler STATE must be a dedicated-filesystem bind at Project/state",
              "logical compiler STATE does not bind the exact selected physical /state directory","physical compiler directory owner differs"}
        reason=str(error) if type(error) is Hold and str(error) in safe else "installation evidence missing, incompatible, changed or unverified"
        print("HOLD: "+reason,file=sys.stderr)
        return 2
    return 0


if __name__=="__main__":
    sys.exit(main())
, wheel_metadata, re.M|re.I)
            need(len(flags)==1, 'invalid wheel installation scheme')
            site = purelib if flags[0].lower()=='true' else platlib
            installed_raw, installed_row = read(site / record)
            installed = record_rows(installed_raw)
            for name, (digest, size) in installed.items():
                p = (site / name).resolve(strict=True)
                need(p.is_relative_to(prefix) and str(p) in measured and p not in owned,
                     "foreign or overlapping installed RECORD")
                owned.add(p)
                if name == record:
                    need(digest == size == "", "installed RECORD self hash")
                else:
                    row = measured[str(p)]
                    need(digest == "sha256=" + base64.urlsafe_b64encode(bytes.fromhex(row["sha256"])).decode().rstrip("=")
                         and size == str(row["size"]), "installed RECORD hash differs")
            for name in names:
                if name == record:
                    continue
                data = z.read(name)
                need(rows[name] == (record_hash(data), str(len(data))), "wheel RECORD hash differs")
                # Wheel spread phase: account for the exact installed
                # destination; never accept a relocated payload merely
                # because its digest appears somewhere in the venv.
                relative=name
                if name.startswith(dist.removesuffix(".dist-info")+".data/"):
                    _,scheme,tail=name.split("/",2)
                    need(scheme in ("purelib","platlib","data","scripts") and tail,
                         "unsupported relocated wheel scheme: "+scheme)
                    destination={"purelib":site,"platlib":site,"data":prefix,"scripts":prefix/"bin"}[scheme]/tail
                    relative=os.path.relpath(destination,site)
                    # pip rewrites the wheel's literal #!python placeholder
                    # to the exact final-prefix executable. No other byte
                    # substitution is admitted.
                    if scheme=="scripts" and data.startswith((b"#!python\n",b"#!pythonw\n")):
                        data=b"#!"+os.fsencode(prefix/"bin/python")+b"\n"+data.split(b"\n",1)[1]
                destination=(site/relative).resolve(strict=True)
                need(relative in installed and measured[str(destination)]["sha256"] == sha(data),
                     "installed wheel member differs: "+name)
            distributions[dist] = dict(wheel=wheel, record=installed_row, members=len(installed))
    need({p.name for p in site.glob("*.dist-info")} == set(distributions), "extra or missing installed distribution")
    for p in site.rglob("*"):
        if p.is_file():
            need(p in owned, "unowned installed module")
    need(len([d for d in distributions if d.startswith("zog-")]) == 1
         and not any(d.startswith(("image_build-", "box_control-", "root_control-", "build_record-", "host_install-"))
                     for d in distributions), "aggregate zog required, not component wheels")
    return distributions


def runtime_layout(cfg, owner):
    prefix, interpreter, site = map(path, (cfg["prefix"], cfg["interpreter"], cfg["site"]))
    need(interpreter == prefix / "bin/python" and site.is_relative_to(prefix), "invalid selected runtime layout")
    # Protect the I/O boundary: never include Project, STATE or generation
    # payloads in the installed closure, nor allow a broad root scan.
    project=path(owner["project_path"])
    roots=[prefix,*map(path,cfg["native_roots"])]
    need(all(p!=Path("/") and not p.is_relative_to(project) and not project.is_relative_to(p)
             for p in roots) and all(p.name=="python3.12" for p in roots[1:]),"foreign runtime inventory root")
    need(all(not path(p).is_relative_to(project) for p in cfg["native_files"]), "runtime file in Project")
    return prefix,interpreter,site,roots


def base_identity(prefix, interpreter, measured, observation, roots):
    """Bind the configured copied base, not CPython's basename fallback."""
    raw, row = read(prefix/"pyvenv.cfg")
    need(row == measured[str(prefix/"pyvenv.cfg")], "venv configuration changed")
    values = {}
    for line in raw.decode("utf-8").splitlines():
        key, sep, value = line.partition("=")
        need(sep and key.strip() not in values, "invalid venv configuration")
        values[key.strip()] = value.strip()
    base = path(values.get("executable", ""))
    home = path(values.get("home", ""))
    need(base.parent == home and base.name == "python3.12"
         and not base.is_relative_to(prefix)
         and str(base) in measured
         and measured[str(base)]["sha256"] == measured[str(interpreter)]["sha256"]
         and values.get("include-system-site-packages") == "false"
         and observation["version"].split()[0] == values.get("version")
         and observation["kernel_executable"] == str(interpreter),
         "configured Python base identity differs")
    direct = decode(command([base,"-I","-B","-c",
        "import json,os,sys,sysconfig;print(json.dumps(dict(version=sys.version,soabi=sysconfig.get_config_var('SOABI'),base_prefix=sys.base_prefix,kernel_executable=os.readlink('/proc/self/exe'),stdlib=sysconfig.get_path('stdlib'),platstdlib=sysconfig.get_path('platstdlib'))))"]).encode())
    need(direct["kernel_executable"] == str(base)
         and all(direct[k] == observation[k] for k in ("version","soabi","base_prefix"))
         and direct["stdlib"] == observation["stdlib"]
         and all(Path(p).resolve() in roots[1:] for p in (direct["stdlib"],direct["platstdlib"])),
         "configured Python base runtime differs")
    return dict(configured_base=str(base), configuration=row, direct=direct)


def runtime(cfg, owner, account_report):
    fields(cfg, "prefix interpreter site wheels inventory native_roots native_files native_aliases manifest sources source_receipt launcher")
    prefix,interpreter,site,roots=runtime_layout(cfg,owner)
    expected, _ = bound(cfg["inventory"])
    measured = inventory(roots,cfg["native_files"],cfg["native_aliases"])
    compare_inventory(measured, decode(expected))
    need("include-system-site-packages = false" in (prefix/"pyvenv.cfg").read_text().splitlines(),"system site-packages enabled")
    # No ambient import hook, editable source or stale bytecode.
    need(not list(site.glob("*.pth")) and not (site/"sitecustomize.py").exists()
         and not (site/"usercustomize.py").exists()
         and not any(p.endswith(".pyc") and Path(p).is_relative_to(site) for p in measured),
         "ambient import or bytecode")
    distributions = wheel_closure(prefix, site, cfg["wheels"], measured)
    manifest_raw, manifest_row = bound(cfg["manifest"])
    need(path(cfg["manifest"]["path"]) == site/"zog/_release_manifest.json", "foreign aggregate manifest")
    manifest = decode(manifest_raw)
    need(manifest["distribution"] == "zog", "not an aggregate manifest")
    revisions = {c["program"]:c["revision"] for c in manifest["components"]}
    need(len(revisions) == len(manifest["components"]) and revisions == cfg["sources"]
         and (compatible(revisions) or all(revisions.get(k) == v for k,v in FIXED.items())), "aggregate component revision differs")
    source_raw,source_row=bound(cfg["source_receipt"])
    source=decode(source_raw)
    fields(source,"schema kind aggregate_base overlays sources aggregate_wheel")
    need(source["schema"]==1 and source["kind"]=="zog-compiler-aggregate-source-v1"
         and source["aggregate_base"]["revision"]=="d47d86b363824c718d9c165124cb55bbed12e0f9"
         and all(set(r)=={"revision","tree"} and re.fullmatch("[0-9a-f]{40}",r["tree"])
                 for r in [source["aggregate_base"],*source["overlays"].values()])
         and source["sources"]==revisions and set(COMPATIBLE if compatible(revisions) else FIXED)<=set(source["overlays"])
         and all(source["overlays"][k]["revision"]==revisions[k] for k in source["overlays"])
         and source["aggregate_wheel"]==next(d["wheel"]["sha256"] for name,d in distributions.items() if name.startswith("zog-")),
         "aggregate source receipt differs")
    # Check ELF interpreter and dependency resolution of each ELF in selected
    # runtime, after exact independent byte comparison. Never execute a
    # caller-provided unverified ELF.
    elf = {}
    for name in measured:
        if "link_target" in measured[name]:continue
        with open(name, "rb") as f:
            if f.read(4) != b"\x7fELF":
                continue
        headers = command(["/usr/bin/readelf", "-lW", name])
        loader = re.findall(r"Requesting program interpreter: ([^\]]+)", headers)
        dynamic=command(["/usr/bin/readelf","-dW",name])
        dependencies=command(["/usr/bin/ldd",name]) if loader or "(NEEDED)" in dynamic else ""
        need("not found" not in dependencies, "unresolved ELF dependency")
        aliases = set(loader)
        for line in dependencies.splitlines():
            m = re.search(r"(?:=>\s*)?(/[^\s]+)\s+\(0x", line)
            if m:
                aliases.add(m[1])
        resolved = {alias: str(Path(alias).resolve(strict=True)) for alias in sorted(aliases)}
        need(all(v in measured for v in resolved.values()), "unmeasured ELF dependency")
        elf[name] = resolved
    need(str(interpreter) in elf, "selected interpreter is not ELF")
    launcher = path(cfg["launcher"])
    need(launcher == prefix/"bin/root-control" and str(launcher) in measured, "wrong selected daemon launcher")
    need(launcher.read_bytes().splitlines()[0] == b"#!" + os.fsencode(interpreter), "launcher interpreter differs")
    probe = r"""
import importlib,importlib.metadata as md,json,os,sys,sysconfig
from pathlib import Path
from zog.box_control.shared_builds import CLIENT_COMPLETE
from zog.root_control.shared_compilation import LIVE_ACTIVATION
from zog.root_control.shared_execution import CAPABILITY_COMPLETE
d=md.distribution('zog')
entries={e.name:e.value for e in d.entry_points if e.group=='console_scripts'}
assert entries['root-control']=='zog.root_control.daemon:main'
assert entries['image-build']=='zog.image_build.__main__:main'
assert entries['host-install-compiler-installation-inspect']=='zog.host_install.compiler_installation_evidence:main'
origins={}
for name in ('image_build','box_control','root_control','build_record','host_install','host_deploy'):
    module=importlib.import_module('zog.'+name)
    origins[name]=module.__file__
print(json.dumps(dict(prefix=sys.prefix,executable=sys.executable,base_executable=str(Path(sys._base_executable).resolve()),base_prefix=sys.base_prefix,version=sys.version,
    kernel_executable=os.readlink('/proc/self/exe'),stdlib=sysconfig.get_path('stdlib'),soabi=sysconfig.get_config_var('SOABI'),site=sysconfig.get_path('purelib'),sys_path=sys.path,
    origins=origins,entry_points=entries,client_complete=CLIENT_COMPLETE,
    live_activation=LIVE_ACTIVATION,capability_complete=CAPABILITY_COMPLETE),sort_keys=True))
"""
    observation = decode(command([interpreter,"-I","-B","-c",probe]).encode())
    need(observation["prefix"] == str(prefix) and observation["executable"] == str(interpreter)
         and observation["site"] == str(site) and observation["version"].startswith("3.12.")
         and all(v in measured for v in observation["origins"].values())
         and all(p and (Path(p).is_relative_to(site) or
                 any(Path(p).is_relative_to(root) for root in cfg["native_roots"]) or
                 (p.endswith(".zip") and not Path(p).exists())) for p in observation["sys_path"]),
         "installed interpreter/import closure differs")
    base_binding = base_identity(prefix, interpreter, measured, observation, roots)
    need(observation["client_complete"] is compatible(revisions) and observation["live_activation"] is False
         and observation["capability_complete"] is False, "unreviewed capability selection")
    # Verify the exact producer can actually import and use the installed
    # aggregate without root privileges or ambient source. This is not a
    # service launch or socket-peer authentication.
    a=account_report["project_owner"]
    producer=subprocess.run([interpreter,"-I","-B","-c",probe],user=a["uid"],group=a["gid"],
        extra_groups=[] if compatible(revisions) else a["supplementary"],cwd="/",env=ENV,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120,check=True)
    need(decode(producer.stdout)==observation,"selected producer installed import differs")
    need(command([interpreter,"-I","-B","-m","pip","--isolated","check"]).strip()
         == "No broken requirements found.", "dependency closure differs")
    need(inventory([prefix,*cfg["native_roots"]],cfg["native_files"],cfg["native_aliases"]) == measured, "runtime changed during probe")
    return dict(inventory=measured, distributions=distributions, manifest=manifest_row,
                sources=revisions, source_receipt=source_row, elf=elf, observation=observation, base_binding=base_binding, capability="client-capable" if compatible(revisions) else "off",
                producer_import="observed-under-selected-uid-gid",
                pip_check="No broken requirements found.")


def probe_peer(interpreter,sock,server_pid,peer,groups):
    """Explicit read-only transport observation, not a shared-opening grant.

    Pinned RootControlDaemon.serve captures SO_PEERCRED before decoding each
    request. Verify the actual selected nonroot process and the actual server
    PID on this connection. Ping success does not grant execution authority.
    """
    probe=r"""
import json,os,socket,struct,sys,time
from zog.box_control.root_protocol import encode,decode
uid,gid,pid=int(sys.argv[2]),int(sys.argv[3]),int(sys.argv[4])
assert os.getresuid()==(uid,uid,uid) and os.getresgid()==(gid,gid,gid)
assert os.readlink('/proc/self/ns/user')==sys.argv[5]
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
    conn.settimeout(5);conn.connect(sys.argv[1])
    observed=struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
    assert observed==(pid,0,0)
    conn.sendall(encode({'operation':'ping'}))
    assert decode(conn,deadline=time.monotonic()+5)=={'ok':True}
print(json.dumps(dict(peer=[os.geteuid(),os.getegid()],server=list(observed),operation='ping',transport_only=True)))
"""
    ns=os.readlink("/proc/self/ns/user")
    need(ns==os.readlink("/proc/1/ns/user")==os.readlink(f"/proc/{server_pid}/ns/user"),"controller user namespace differs")
    result=subprocess.run([interpreter,"-I","-B","-c",probe,str(sock),str(peer[0]),str(peer[1]),str(server_pid),ns],
        user=peer[0],group=peer[1],extra_groups=groups,cwd="/",env=ENV,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,check=True)
    observed=decode(result.stdout)
    need(observed==dict(peer=list(peer),server=[server_pid,0,0],operation="ping",transport_only=True), "peer transport readback differs")
    return observed


def probe_shared_mode(interpreter,sock,server_pid,peer,project):
    """Prove the running dispatcher reached enabled mode, not only disk config.

    Both an exact no-grant refusal and the exact shared capability response
    establish the same mode observation. The grant remains separately owned.
    """
    program=r"""
import json,os,socket,struct,sys,time
from zog.box_control.root_protocol import encode,decode
from zog.box_control.shared_protocol import CAPABILITIES
uid,gid,pid=int(sys.argv[2]),int(sys.argv[3]),int(sys.argv[4])
assert os.getresuid()==(uid,uid,uid) and os.getresgid()==(gid,gid,gid)
assert not os.getgroups()
assert os.readlink('/proc/self/ns/user')==sys.argv[6]
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
    s.settimeout(5);s.connect(sys.argv[1])
    assert struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))==(pid,0,0)
    s.sendall(encode(dict(operation='shared_compilation_capabilities',
        project_root=sys.argv[5],shared_contract='zog-shared-compilation-v1')))
    r=decode(s,deadline=time.monotonic()+5)
assert r=={'ok':True,'result':CAPABILITIES} or (r.get('ok') is False and r.get('error')=='no selected shared Project/peer grant'),r
print(json.dumps(dict(mode='enabled-dispatch-observed',grant_authorized=False)))
"""
    ns=os.readlink("/proc/self/ns/user")
    need(ns==os.readlink("/proc/1/ns/user")==os.readlink(f"/proc/{server_pid}/ns/user"),"controller user namespace differs")
    result=subprocess.run([interpreter,"-I","-B","-c",program,str(sock),str(peer[0]),str(peer[1]),str(server_pid),str(project),ns],
        user=peer[0],group=peer[1],extra_groups=[],cwd="/",env=ENV,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,check=True)
    observed=decode(result.stdout)
    need(observed==dict(mode="enabled-dispatch-observed",grant_authorized=False),"active shared mode differs")
    return observed


def manager(cfg, runtime_cfg, measured, peer, groups, project=None):
    fields(cfg, "unit files expected_sha256 parser socket shared_config expected_state process_argv_sha256 journal_enabled peer_probe")
    need(type(cfg["peer_probe"]) is bool and type(cfg["journal_enabled"]) is bool,"explicit boolean service observations required")
    need(re.fullmatch(r"[A-Za-z0-9_.@-]+\.service", cfg["unit"]), "invalid service name")
    # Reuse the reviewed independent parser, loaded only after its selected
    # installed bytes and the runtime have been independently measured.
    parser_raw, parser_row = bound(cfg["parser"])
    parser_module="zog/host_install/compiler_systemd_command_identity.py" if compatible(runtime_cfg["sources"]) else "zog/host_deploy/fonts_systemd_command_identity.py"
    need(path(cfg["parser"]["path"])==path(runtime_cfg["site"])/parser_module
         and measured.get(parser_row["path"])==parser_row, "foreign manager parser")
    import importlib.util
    spec = importlib.util.spec_from_file_location("_reviewed_manager_parser", parser_row["path"])
    parser = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(parser)
    need(Path("/proc/1/comm").read_text().strip() == "systemd", "actual systemd PID1 required")
    need(command(["/usr/bin/systemctl", "--version"]).splitlines()[0].split()[1] == "252"
         and command(["/usr/bin/systemctl","show","--property=Version","--value"]).strip().split(".",1)[0]=="252", "systemd 252 required")
    stable_keys = ("FragmentPath","DropInPaths","ExecStart","ExecStartPre","User","Group",
                   "SupplementaryGroups","WorkingDirectory","EnvironmentFiles","Environment",
                   "ExecStartPost","ExecStop","ExecStopPost","ProtectSystem","ReadWritePaths",
                   "PrivateMounts","PrivateNetwork","NoNewPrivileges","CapabilityBoundingSet",
                   "MemoryMax","TasksMax","UnitFileState","LoadState")
    volatile = ("ActiveState","SubState","MainPID","ControlPID","InvocationID","Job","NeedDaemonReload","ControlGroup")
    keys = stable_keys + volatile
    result = command(["/usr/bin/systemctl","--no-pager","--all","show",
                      "--property="+",".join(keys),cfg["unit"]])
    raw = dict(l.split("=",1) for l in result.splitlines())
    need(set(raw) == set(keys), "incomplete manager evidence")
    need(raw["LoadState"] == "loaded" and raw["NeedDaemonReload"] == "no"
         and raw["ControlPID"] == "0" and raw["Job"] in ("","0"), "service change or job pending")
    # Unsupported extra hooks refuse, rather than treat volatile text as stable.
    need(all(not raw[k] for k in ("ExecStartPost","ExecStop","ExecStopPost")), "unsupported extra service hooks")
    stable, _ = parser.normalize_effective({k:raw[k] for k in stable_keys}, stable_keys)
    need(sha(canonical(stable)) == hexdigest(cfg["expected_sha256"]), "effective service selection differs")
    # Initial closed environment contract: no unknown environment files or
    # command hooks. The exact socket and journal selection must agree with
    # the loaded service, not merely match a self-consistent digest.
    need(not stable["EnvironmentFiles"],"unsupported environment file in controller unit")
    env={}
    for setting in shlex.split(stable["Environment"]):
        k,sep,v=setting.partition("=")
        need(sep and k not in env and k in {"ROOT_CONTROL_SOCKET","ROOT_CONTROL_SOCKET_GID","ROOT_CONTROL_JOURNAL_BARRIER"},
             "unsupported controller service environment")
        env[k]=v
    need(env.get("ROOT_CONTROL_SOCKET","/run/zog/root-control.sock")==cfg["socket"]
         and env.get("ROOT_CONTROL_SOCKET_GID")==str(peer[1])
         and (env.get("ROOT_CONTROL_JOURNAL_BARRIER")=="1")==cfg["journal_enabled"],"controller socket/journal environment differs")
    files = [bound(ref) for ref in cfg["files"]]
    expected_paths = [raw["FragmentPath"], *raw["DropInPaths"].split()]
    need([row["path"] for _,row in files] == expected_paths, "loaded fragment/drop-in selection differs")
    parser.verify_composed(files[0][0],[body for body,_ in files[1:]],stable)
    need(not stable["ExecStartPre"],"initial controller profile does not admit prestart hooks")
    # An isolated manager launch is required; the installed console wrapper
    # is still audited, but a plain wrapper invocation is not an isolated
    # interpreter launch. No service is modified to achieve this.
    cmd=stable["ExecStart"][0]
    expected=[runtime_cfg["interpreter"],"-I","-B","-m","zog.root_control.daemon"]
    need(cmd["path"]==expected[0] and shlex.split(cmd["argv"])==expected
         and cmd["flags"]=={"ignore_errors":"no","flags":""}, "loaded daemon launcher differs or is not isolated")
    shared, shared_row = bound(cfg["shared_config"])
    mode=decode(shared).get("mode")
    need(shared_row["path"] == "/etc/zog/shared-execution.json" and shared_row["mode"]==0o600
         and decode(shared) == {"schema":"zog-shared-startup-v1","mode":mode}
         and (mode=="recovery" or mode=="enabled" and compatible(runtime_cfg["sources"]) and cfg["journal_enabled"]), "unsupported selected shared mode")
    # Do not output service environment or argv; expected digest binds them.
    process = dict(state=raw["ActiveState"], substate=raw["SubState"], pid=int(raw["MainPID"]),
                   invocation=raw["InvocationID"], cgroup=raw["ControlGroup"])
    sock = path(cfg["socket"])
    need(process["state"]==cfg["expected_state"],"selected service activation changed")
    if process["state"] == "inactive":
        need(process["pid"] == 0 and process["substate"] == "dead" and not sock.exists()
             and cfg["process_argv_sha256"] is None and cfg["peer_probe"] is False,
             "inactive service has process or socket")
        process["runtime"]="inactive-not-observed"
    else:
        need(process["state"] == "active" and process["substate"] == "running" and process["pid"] > 1,
             "unsupported service state")
        p=Path("/proc")/str(process["pid"])
        need(str((p/"exe").resolve(strict=True)) == runtime_cfg["interpreter"], "active executable differs")
        status = dict(line.split(":",1) for line in (p/"status").read_text().splitlines() if ":" in line)
        need("0::"+process["cgroup"] in (p/"cgroup").read_text().splitlines(),"active manager cgroup differs")
        # Never emit raw process environment. Reject path/import/loader
        # overrides rather than treat an otherwise matching executable as
        # the selected runtime.
        process_env=dict(v.split(b"=",1) for v in (p/"environ").read_bytes().split(b"\0") if b"=" in v)
        need(not any(k.startswith((b"PYTHON",b"LD_")) for k in process_env), "ambient active runtime environment")
        need(all(process_env.get(k.encode())==v.encode() for k,v in env.items()),"active controller environment differs")
        need(status["Uid"].split() == status["Gid"].split() == ["0"]*4, "daemon identity differs")
        exe_stat=(p/"exe").stat()
        need([exe_stat.st_dev,exe_stat.st_ino]==measured[runtime_cfg["interpreter"]]["inode"]
             and sha((p/"cmdline").read_bytes())==hexdigest(cfg["process_argv_sha256"]), "active interpreter inode/argv differs")
        mapped={}
        for line in (p/"maps").read_text().splitlines():
            parts=line.split(None,5)
            if len(parts)<6 or not parts[5].startswith("/"):
                continue
            name=parts[5]
            need(not name.endswith(" (deleted)"),"active mapping deleted")
            real=str(Path(name).resolve(strict=True))
            # Require every file mapping in the selected closure, including
            # non-executable portions of loaded libraries.
            need(real in measured and int(parts[4])==measured[real]["inode"][1], "unmeasured active file mapping")
            dev=parts[3].split(":")
            need(os.makedev(int(dev[0],16),int(dev[1],16))==measured[real]["inode"][0],"active mapping device differs")
            mapped[name]=real
        process.update(mapped=dict(sorted(mapped.items())),starttime=(p/"stat").read_text().rsplit(")",1)[1].split()[19],
                       mount_namespace=os.readlink(p/"ns/mnt"),
                       executable=read(runtime_cfg["interpreter"],content=False)[1])
        need(process["mount_namespace"] == os.readlink("/proc/1/ns/mnt") == os.readlink("/proc/self/ns/mnt"),
             "controller mount namespace differs")
        st=sock.lstat()
        need(stat.S_ISSOCK(st.st_mode) and st.st_uid==0, "foreign controller socket")
        access(sock,peer,2)
        for parent in sock.parents:access(parent,peer,1)
        matches=[l.split() for l in Path("/proc/net/unix").read_text().splitlines()[1:] if l.split()[-1]==str(sock)]
        need(len(matches)==1 and matches[0][3]=="00010000", "missing unique listening socket")
        sockid=matches[0][6]
        need(any(os.readlink(fd)=="socket:["+sockid+"]" for fd in (p/"fd").iterdir()), "socket not held by selected process")
        process.update(socket=dict(path=str(sock),inode=[st.st_dev,st.st_ino],uid=st.st_uid,gid=st.st_gid,
                                   mode=stat.S_IMODE(st.st_mode),kernel_inode=sockid),
                       runtime="active-manager-observed")
    transport=None
    live_shared=None
    if cfg["peer_probe"]:
        need(process["runtime"]=="active-manager-observed","peer probe requires active manager-observed service")
        transport=probe_peer(runtime_cfg["interpreter"],sock,process["pid"],peer,[] if compatible(runtime_cfg["sources"]) else groups)
    if mode=="enabled" and process["runtime"]=="active-manager-observed":
        need(transport is not None and project is not None,"active enabled mode requires selected peer observation")
        live_shared=probe_shared_mode(runtime_cfg["interpreter"],sock,process["pid"],peer,project)
    protected_dirs={}
    for p in (Path("/var/lib/zog/shared-build-resources"),Path("/var/lib/zog/shared-build-approvals")):
        fd=directory(p,True)
        try:
            st=os.fstat(fd)
            need(stat.S_IMODE(st.st_mode)==0o700,"shared protected directory mode differs")
            protected_dirs[str(p)]=dict(inode=[st.st_dev,st.st_ino],mount_id=mount_id(fd))
        finally:os.close(fd)
    return dict(unit=cfg["unit"],systemd=252,effective_sha256=sha(canonical(stable)),files=[r for _,r in files],
                protected_dirs=protected_dirs,journal_enabled=cfg["journal_enabled"],shared_mode=mode,live_shared=live_shared,
                parser=parser_row,shared_config=shared_row,process=process,
                authenticated_controller_peer="transport-only" if transport is not None else "not-observed",
                transport_peer=transport,execution_peer_authorized=False)


def journal(cfg, rt, sv, runtime_cfg):
    fields(cfg,"helper source build_receipt")
    _, row=bound(cfg["helper"])
    need(row["path"]=="/usr/libexec/zog/journal-wait" and row["mode"]&0o111, "wrong journal helper")
    _, source=bound(cfg["source"])
    need(source["path"]==str(path(runtime_cfg["site"])/"zog/root_control/native/journal-wait.c")
         and rt["inventory"].get(source["path"])==source,"installed journal helper source differs")
    raw, receipt=bound(cfg["build_receipt"])
    r=decode(raw)
    need(r==dict(schema=1,source_sha256=source["sha256"],executable_sha256=row["sha256"],
                 root_control_revision=runtime_cfg["sources"]["root-control"]), "journal build receipt differs")
    elf=command(["/usr/bin/readelf","-lW",row["path"]])
    need("INTERP" not in elf and "LOAD" in elf, "journal helper not static ELF")
    arch=command(["/usr/bin/readelf","-hW",row["path"]])
    machine={"x86_64":"Advanced Micro Devices X86-64","aarch64":"AArch64"}.get(platform.machine())
    need(machine is not None and any(l.split(":",1)[1].strip()==machine for l in arch.splitlines() if "Machine:" in l),"journal helper architecture differs")
    broker=Path("/run/zog-journal-broker/socket")
    broker_state=Path("/var/lib/zog/journal-barriers")
    observed={"status":"not-running"}
    if sv["process"]["runtime"]=="active-manager-observed" and sv["journal_enabled"]:
        fd=directory(broker_state,True)
        try:st=os.fstat(fd);observed["directory_inode"]=[st.st_dev,st.st_ino]
        finally:os.close(fd)
        st=broker.lstat();need(stat.S_ISSOCK(st.st_mode) and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o666,"journal broker socket differs")
        matches=[l.split() for l in Path("/proc/net/unix").read_text().splitlines()[1:] if l.split()[-1]==str(broker)]
        need(len(matches)==1 and matches[0][3]=="00010000","journal listener missing")
        pid=sv["process"]["pid"]
        need(any(os.readlink(fd)=="socket:["+matches[0][6]+"]" for fd in (Path("/proc")/str(pid)/"fd").iterdir()),"journal listener not held by daemon")
        observed.update(status="active-manager-observed",socket_inode=[st.st_dev,st.st_ino],kernel_inode=matches[0][6])
    else:need(not broker.exists() and not broker.is_symlink(),"unexpected journal broker socket")
    supported=False
    first,second=socket.socketpair()
    with first,second:
        # Local ephemeral socket, no controller RPC, no service action.
        try:
            pidfd=first.getsockopt(socket.SOL_SOCKET,77)
            os.close(pidfd);supported=True
        except OSError:pass
    return dict(helper=row,source=source,build_receipt=receipt,static=True,peer_pidfd_supported=supported,broker=observed)


def identity(cfg, selection, interpreter):
    fields(cfg,"record host_reference state_reference")
    raw, row=bound(cfg["record"])
    record=decode(raw)
    # Use canonical Host-install installed record and same-boot identity
    # projection, not arbitrary fixture or source-transfer identities.
    from .state_inspect import inspect_live
    from .state_initialize import authorization, receipt_valid
    from .state_contract import digest
    need(row["path"]=="/etc/zog/host-install/installation.json", "unsupported installation record")
    projection, projection_row=bound(cfg["host_reference"])
    need(projection_row["path"]=="/run/host-install/identity-consumed.json", "unsupported identity projection")
    p=decode(projection)
    fields(p,"schema kind boot_id bootstrap_sha256 marker_sha256 receipt control_authorized transport_enabled")
    with inspect_live() as c:
        b=c.bundle
        need(record==b["installation"] and record["installation_id"]==selection["installation_id"]
             and p["schema"]==1 and p["kind"]=="zog-host-identity-projection" and p["boot_id"]==boot()
             and p["bootstrap_sha256"]==digest(b["bootstrap"]) and p["marker_sha256"]==digest(b["marker"]),
             "installed identity projection differs")
        receipt_valid(p["receipt"],authorization(b))
        init=b["bootstrap"]["initialization"]
        # No derivation of a Host UUID from EC2, fingerprint or install ID.
        need(init["expected_host_uuid"]==selection["host_id"] and
             init["expected_fingerprint"]==p["receipt"]["fingerprint"], "independent Host UUID/fingerprint not bound")
        state_raw,state_row=bound(cfg["state_reference"])
        # Owner-selected protected association of compiler Project STATE and
        # canonical installed Host STATE, separate from transfer provenance.
        need(decode(state_raw)==dict(schema=1,installation_id=selection["installation_id"],
             state_volume_id=b["bootstrap"]["state"]["state_volume_id"],
             owner_selection=selection["owner_selection"]), "compiler/Host STATE association differs")
        # Use the independently consumed public receipt to read the actual
        # original key under its already installed service account, without
        # running the mutating identity worker or exporting key material.
        identity_path=b["bootstrap"]["state"]["identity_directory"]
        probe="import json,sys;from zog.host_identify.initialization import load_existing;from zog.host_identify.signatures import fingerprint;print(fingerprint(load_existing(sys.argv[1],json.loads(sys.argv[2])).public_key()))"
        key_report=subprocess.run([interpreter,"-I","-B","-c",probe,identity_path,json.dumps(p["receipt"])],
            user=970,group=970,extra_groups=[972,973],env=ENV,cwd="/",stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=True)
        need(key_report.stdout.decode().strip()==p["receipt"]["fingerprint"],"actual consumed identity differs")
        c.recheck()
    return dict(path=row["path"],sha256=row["sha256"],record_id=record["record_id"],
                host_identity_reference=projection_row["path"],host_public_fingerprint=p["receipt"]["fingerprint"],
                state_identity_reference=state_row["path"]), dict(record=row,projection=projection_row,state=state_row)


def current_installation(selection, selected_digest):
    p=path(selection["current_installation"])
    need(p.name=="current-installation.json" and not p.is_relative_to(path(selection["owner_selection"]["project_path"])), "foreign current installation path")
    raw,row=read(p)
    need(decode(raw)==dict(schema=1,kind="zog-compiler-current-installation-v1",phase="current",
        host_id=selection["host_id"],installation_id=selection["installation_id"],project_id=selection["project_id"],
        boot_id=boot(),epoch=selection["epoch"],selection_sha256=selected_digest),"current installation withdrawn or changed")
    return row


def configured_runner_observation(selection, account):
    """Construct the actual installed PR50 runner under PR71 credentials.

    Read-only: no build, controller command, lock acquisition or STATE
    initialization. The selected provenance/controller bytes are already
    independently bound and the actual numeric owner is not substituted.
    """
    program=r"""
import json,os,sys
from pathlib import Path
from zog.image_build.configuration import configured_runner
from zog.image_build.portable_authority import protected_bytes
assert os.getresuid()==(int(sys.argv[3]),)*3
assert os.getresgid()==(int(sys.argv[4]),)*3 and not os.getgroups()
raw=json.loads(protected_bytes(sys.argv[1]))
runner=configured_runner(sys.argv[1],sys.argv[2])
control=runner.execute.control
control.project.require_state_allowed()
assert str(control.project.path)==raw['project_root']
assert str(control.project.state_dir)==sys.argv[2]
assert str(control.systemd_transport.socket_path)==raw['socket_path']
assert runner.timeout==raw['execution_timeout_seconds']
print(json.dumps(dict(project=str(control.project.path),state=str(control.project.state_dir),
    socket=str(control.systemd_transport.socket_path),peer=[os.geteuid(),os.getegid()],
    timeout=runner.timeout,controller=runner.execute.configuration()),sort_keys=True))
"""
    owner=selection["owner_selection"]
    result=subprocess.run([selection["runtime"]["interpreter"],"-I","-B","-c",program,
         selection["configs"]["controller"]["path"],owner["state_path"],str(account["uid"]),str(account["gid"])],
         user=account["uid"],group=account["gid"],extra_groups=[],env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},
         cwd="/",stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=True)
    observed=decode(result.stdout)
    need(observed["project"]==owner["project_path"] and observed["state"]==owner["state_path"]
         and observed["peer"]==owner["controller_peer"] and observed["socket"]==selection["services"]["socket"],
         "configured installed producer route differs")
    return observed


def current_response(observed):
    """Exact PR71 direct verifier response; never project a recovery PASS
    into active execution admission. Detailed mode and capability facts
    remain in the immutable seven reports and are reobserved before here.
    """
    svc=observed["services"]
    state=svc["process"]["runtime"]
    peer=svc.get("authenticated_controller_peer","not-observed")
    if state=="active-manager-observed":
        need(svc.get("shared_mode")=="enabled"
             and observed["runtime"].get("capability")=="client-capable"
             and svc.get("live_shared")==dict(mode="enabled-dispatch-observed",grant_authorized=False)
             and peer=="transport-only"
             and observed["journal"].get("broker",{}).get("status")=="active-manager-observed"
             and observed["journal"].get("peer_pidfd_supported") is True,
             "native enabled manager/journal/transport evidence required")
    else:
        need(state=="inactive-not-observed" and peer=="not-observed","unsupported service observation")
    return dict(status="current-installation-observation",service=state,
        authenticated_controller_peer=peer,execution_authorized=False,
        grant_authorized=False,native_compiler_accepted=False)


def observe(selection, selected_digest):
    fields(selection,"schema kind host_id installation_id project_id owner_selection runtime services journal identity fence configs current_installation epoch")
    need(selection["schema"]==1 and selection["kind"]==SELECTION, "foreign selection")
    for key in ("host_id","installation_id","project_id"):
        need(type(selection[key]) is str and 0<len(selection[key])<=256, "missing independent identity")
    owner=selection["owner_selection"]
    fields(owner,"project_path project_owner state_path state_backing controller_peer")
    need(os.geteuid()==os.getegid()==0, "trusted local root observer required")
    need(type(selection["epoch"]) is str and bool(re.fullmatch("[0-9a-f]{32}",selection["epoch"])),"explicit installation epoch required")
    initial_boot=boot()
    current=current_installation(selection,selected_digest)
    fence_raw,fence_row=bound(selection["fence"])
    fence=decode(fence_raw)
    fields(fence,"schema kind host_id project_id boot_id expires_at authority writer_exclusion")
    need(fence["schema"]==1 and fence["kind"]=="zog-compiler-observation-fence-v1"
         and fence["host_id"]==selection["host_id"] and fence["project_id"]==selection["project_id"]
         and fence["boot_id"]==initial_boot and type(fence["expires_at"]) is int
         and time.time()<fence["expires_at"] and bool(fence["authority"]) and fence["writer_exclusion"] is True,
         "external observation fence missing or expired")
    # The file records a trusted external decision. It does not itself fence.
    fields(selection["configs"],"provenance controller")
    prov_raw,prov=bound(selection["configs"]["provenance"])
    ctrl_raw,ctrl=bound(selection["configs"]["controller"])
    p,c=decode(prov_raw),decode(ctrl_raw)
    need([p["host_id"],p["project_id"]]==[selection["host_id"],selection["project_id"]]
         and c["project_root"]==owner["project_path"] and c["socket_path"]==selection["services"]["socket"],
         "selected producer/controller configuration differs")
    a=accounts(owner)
    st=storage(owner)
    for ref in selection["configs"].values():
        config_path=path(ref["path"])
        access(config_path,pair(owner["project_owner"]),4)
        for parent in config_path.parents:access(parent,pair(owner["project_owner"]),1)
    rt=runtime(selection["runtime"],owner,a)
    if compatible(selection["runtime"]["sources"]):
        rt["configured_runner"]=configured_runner_observation(selection, a["project_owner"])
    sv=manager(selection["services"],selection["runtime"],rt["inventory"],pair(owner["controller_peer"]),a["controller_peer"]["supplementary"],owner["project_path"])
    j=journal(selection["journal"],rt,sv,selection["runtime"])
    ir,ident=identity(selection["identity"],selection,selection["runtime"]["interpreter"])
    need(boot()==initial_boot and accounts(owner)==a and storage(owner)==st
         and manager(selection["services"],selection["runtime"],rt["inventory"],pair(owner["controller_peer"]),a["controller_peer"]["supplementary"],owner["project_path"])==sv
         and bound(selection["fence"])[1]==fence_row and time.time()<fence["expires_at"]
         and current_installation(selection,selected_digest)==current
         and bound(selection["configs"]["provenance"])[1]==prov
         and bound(selection["configs"]["controller"])[1]==ctrl, "observation changed")
    return initial_boot,ir,st["backing"],dict(accounts=a,storage=st,runtime=rt,services=sv,journal=j,
             identity=ident,fence=dict(reference=fence_row,current_installation=current,external_fence_required=True,
                                      provenance=prov,controller=ctrl))


def load_selection(ref):
    raw,_=bound(ref)
    return decode(raw)


def report_body(role,data,s,selection_sha,b):
    return dict(schema=1,kind="zog-compiler-installation-"+role+"-v1",
                host_id=s["host_id"],installation_id=s["installation_id"],project_id=s["project_id"],
                selection_sha256=selection_sha,boot_id=b,observation=data)


def write_new(folder,name,raw,mode):
    fd=os.open(folder/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode)
    with os.fdopen(fd,"wb") as f:
        f.write(raw)
        f.flush()
        os.fchmod(f.fileno(),mode)
        os.fsync(f.fileno())


def sync(p):
    fd=directory(p,True)
    try:os.fsync(fd)
    finally:os.close(fd)


def publish_noreplace(temp,dest):
    # Linux renameat2(RENAME_NOREPLACE), no check-then-replace fallback.
    libc=ctypes.CDLL(None,use_errno=True)
    ret=libc.renameat2(-100,os.fsencode(temp),-100,os.fsencode(dest),1)
    if ret!=0:
        raise OSError(ctypes.get_errno(),"protected evidence publication refused")


def collect(ref, dest):
    s=load_selection(ref)
    dest=path(dest)
    fd=directory(dest.parent,True);os.close(fd)
    need(not dest.exists() and not dest.is_symlink(), "evidence destination already exists")
    need(not dest.is_relative_to(path(s["owner_selection"]["project_path"])), "evidence inside Project")
    for parent in dest.parents:access(parent,pair(s["owner_selection"]["project_owner"]),1)
    b,ir,backs,reports=observe(s,ref["sha256"])
    temp=dest.parent/(".installation-evidence-"+uuid.uuid4().hex)
    temp.mkdir(mode=0o700)
    refs={}
    for role in ROLES:
        body=canonical(report_body(role,reports[role],s,ref["sha256"],b))
        name=role+".json"
        write_new(temp,name,body,0o400)
        refs[role]=dict(path=str(dest/name),sha256=sha(body),size=len(body))
    summary=dict(schema=1,kind=KIND,host_id=s["host_id"],installation_id=s["installation_id"],
                 project_id=s["project_id"],purpose="ordinary-compiler-input",observed_at=int(time.time()),
                 boot_id=b,architecture=platform.machine(),selection_sha256=ref["sha256"],
                 owner_selection=s["owner_selection"],installation_record=ir,backing=backs,
                 reports=refs,result="observed-matches-selected-installation",execution_authorized=False,
                 grant_authorized=False,native_compiler_accepted=False)
    raw=canonical(summary)
    need(len(raw)<=SUMMARY_LIMIT,"summary too large")
    write_new(temp,"summary.json",raw,0o444)
    # Root-owned reports stay private; Image-build can read summary only.
    temp.chmod(0o755)
    sync(temp)
    need(load_selection(ref)==s and boot()==b,"selection changed before publication")
    # Recheck the exact current installation just before publishing; no
    # stale pointer may be substituted between the observation and output.
    need(current_installation(s,ref["sha256"])==reports["fence"]["current_installation"],"current selection changed before publication")
    publish_noreplace(temp,dest)
    sync(dest.parent)
    return dict(identity=s["installation_id"],evidence_path=str(dest/"summary.json"),evidence_sha256=sha(raw))


def verify(ref,descriptor):
    fields(descriptor,"identity evidence_path evidence_sha256")
    s=load_selection(ref)
    raw,_=bound(dict(path=descriptor["evidence_path"],sha256=descriptor["evidence_sha256"]),limit=SUMMARY_LIMIT)
    summary=decode(raw)
    summary_path=path(descriptor["evidence_path"])
    access(summary_path,pair(s["owner_selection"]["project_owner"]),4)
    for parent in summary_path.parents:access(parent,pair(s["owner_selection"]["project_owner"]),1)
    fields(summary,"schema kind host_id installation_id project_id purpose observed_at boot_id architecture selection_sha256 owner_selection installation_record backing reports result execution_authorized grant_authorized native_compiler_accepted")
    need(summary["schema"]==1 and summary["kind"]==KIND and summary["purpose"]=="ordinary-compiler-input"
         and summary["result"]=="observed-matches-selected-installation" and summary["architecture"]==platform.machine()
         and summary["boot_id"]==boot() and summary["selection_sha256"]==ref["sha256"]
         and summary["owner_selection"]==s["owner_selection"] and summary["installation_id"]==descriptor["identity"]
         and all(summary[k]==s[k] for k in ("host_id","installation_id","project_id"))
         and all(summary[k] is False for k in ("execution_authorized","grant_authorized","native_compiler_accepted")),
         "stale or foreign installation summary")
    need(type(summary["observed_at"]) is int and 0<=summary["observed_at"]<=int(time.time())
         and set(summary["reports"])==set(ROLES), "incomplete or invalid reports")
    saved={}
    for role,r in summary["reports"].items():
        fields(r,"path sha256 size")
        need(path(r["path"])==path(descriptor["evidence_path"]).parent/(role+".json"), "foreign report path")
        body,_=bound(dict(path=r["path"],sha256=r["sha256"]))
        need(len(body)==r["size"],"report size differs")
        report=decode(body)
        need(report==report_body(role,report["observation"],s,ref["sha256"],summary["boot_id"]),
             "report binding differs")
        saved[role]=report["observation"]
    b,ir,backs,observed=observe(s,ref["sha256"])
    need(b==summary["boot_id"] and ir==summary["installation_record"] and backs==summary["backing"]
         and observed==saved, "stale installed runtime, service, account or backing")
    need(bound(dict(path=descriptor["evidence_path"],sha256=descriptor["evidence_sha256"]),limit=SUMMARY_LIMIT)[0]==raw
         and load_selection(ref)==s and current_installation(s,ref["sha256"])==saved["fence"]["current_installation"],
         "summary or selected installation changed")
    return current_response(observed)


def inventory_candidate(ref,dest):
    """Propose exact installed inventory, not independent approval."""
    need(os.geteuid()==os.getegid()==0,"trusted root observer required")
    request=load_selection(ref)
    fields(request,"schema kind owner_selection runtime")
    need(request["schema"]==1 and request["kind"]=="zog-compiler-runtime-inventory-request-v1","foreign inventory request")
    cfg=request["runtime"]
    fields(cfg,"prefix interpreter site wheels native_roots native_files native_aliases")
    prefix,_,site,roots=runtime_layout(cfg,request["owner_selection"])
    dest=path(dest);fd=directory(dest.parent,True);os.close(fd)
    need(not dest.exists() and not dest.is_symlink() and not dest.is_relative_to(path(request["owner_selection"]["project_path"])),"foreign inventory output")
    measured=inventory(roots,cfg["native_files"],cfg["native_aliases"])
    distributions=wheel_closure(prefix,site,cfg["wheels"],measured)
    need(inventory(roots,cfg["native_files"],cfg["native_aliases"])==measured and load_selection(ref)==request,"inventory observation changed")
    temp=dest.parent/(".runtime-inventory-"+uuid.uuid4().hex);temp.mkdir(mode=0o700)
    raw=canonical({name:{k:row[k] for k in ("sha256","size","mode")} for name,row in measured.items()})
    write_new(temp,"inventory.json",raw,0o400)
    write_new(temp,"inventory-readback.json",canonical(dict(schema=1,status="candidate-not-approved",
        selection_sha256=ref["sha256"],inventory=measured,distributions=distributions)),0o400)
    sync(temp);publish_noreplace(temp,dest);sync(dest.parent)
    return dict(status="candidate-not-approved",inventory=dict(path=str(dest/"inventory.json"),sha256=sha(raw)),
                execution_authorized=False)


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selection",required=True)
    parser.add_argument("--expected-selection-sha256",required=True)
    sub=parser.add_subparsers(dest="operation",required=True)
    c=sub.add_parser("collect");c.add_argument("--report-dir",required=True)
    i=sub.add_parser("inventory-candidate");i.add_argument("--report-dir",required=True)
    v=sub.add_parser("verify")
    v.add_argument("--descriptor",required=True)
    v.add_argument("--expected-descriptor-sha256",required=True)
    a=parser.parse_args(argv)
    need(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,"use python -I -B")
    ref=dict(path=a.selection,sha256=a.expected_selection_sha256)
    try:
        if a.operation=="collect":
            result=collect(ref,a.report_dir)
        elif a.operation=="inventory-candidate":
            result=inventory_candidate(ref,a.report_dir)
        else:
            raw,_=bound(dict(path=a.descriptor,sha256=a.expected_descriptor_sha256))
            result=verify(ref,decode(raw))
        print(json.dumps(result,sort_keys=True))
    except (Hold,OSError,ValueError,KeyError,TypeError,ImportError,subprocess.SubprocessError):
        # No environment, secret-bearing command line or key bytes in output.
        # Emit the fixed incompatibility reason where safe; do not expose
        # arbitrary external command errors or secret-bearing values.
        error=sys.exc_info()[1]
        safe={"selected peer differs from in-process producer; no supported peer substitution",
              "nonroot Box-control Project outside selected account home",
              "explicit nonroot UID:GID pair required","numeric account reverse mapping differs",
              "duplicate or incomplete account enumeration","NSS enumeration not proven for non-files account source",
              "selected Project owner differs","selected service activation changed","unreviewed capability selection",
              "external observation fence missing or expired","native enabled manager/journal/transport evidence required",
              "select a separate compiler directory on physical /state, not the protected Host STATE root",
              "selected compiler STATE must be a dedicated-filesystem bind at Project/state",
              "logical compiler STATE does not bind the exact selected physical /state directory","physical compiler directory owner differs"}
        reason=str(error) if type(error) is Hold and str(error) in safe else "installation evidence missing, incompatible, changed or unverified"
        print("HOLD: "+reason,file=sys.stderr)
        return 2
    return 0


if __name__=="__main__":
    sys.exit(main())
