"""Owner-only helpers for disposable recovery admission rejection cases.

The owner first validates actual process/manager observations, then publishes
one deliberately mismatched field in a separately approved negative selection.
These helpers neither change production guards nor issue a role grant. STATE
snapshots stay in owner memory: never print their file contents or digests.
"""
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat


# Each row is (case name, exact HOLD reason, actual exception class name).
CASES = (
    ("wrong_pid", "wrong selected process", "Hold"),
    ("wrong_starttime", "wrong selected process", "Hold"),
    ("wrong_cgroup", "wrong selected process", "Hold"),
    ("wrong_invocation_id", "wrong selected process", "Hold"),
    ("wrong_unit", "effective manager selection differs", "Hold"),
    ("wrong_mount_namespace", "recovery namespaces differ or are not private", "ReceiverHold"),
    ("wrong_network_namespace", "recovery namespaces differ or are not private", "ReceiverHold"),
)
_OTHER_UNIT = "zog-archive-fixture-unrelated-root.service"


def _need(condition, reason):
    if not condition:
        raise ValueError(reason)


def mutate_selection(selected, case):
    """Return a deep copy with exactly one specified admission field changed.

    Keep the original independently observed process and namespace records
    intact. In particular, namespace cases change only approved namespace
    evidence; actual self IDs in grant.process must still match the child.
    The caller recomputes the outer approval digest after this mutation.
    """
    _need(case in {row[0] for row in CASES}, "unknown fixture rejection case")
    changed = copy.deepcopy(selected)
    process = changed["grant"]["process"]
    if case == "wrong_pid":
        record, field = process, "pid"
        _need(type(record[field]) is int and record[field] > 0,
              "invalid observed fixture PID")
        value = record[field] + 1
    elif case == "wrong_starttime":
        record, field = process, "starttime"
        _need(type(record[field]) is str and re.fullmatch(r"[0-9]+", record[field]),
              "invalid observed fixture start time")
        value = str(int(record[field]) + 1)
    elif case == "wrong_cgroup":
        record, field, value = process, "cgroup", "0::/system.slice/" + _OTHER_UNIT + "\n"
    elif case == "wrong_invocation_id":
        record, field = process, "invocation_id"
        _need(type(record[field]) is str and re.fullmatch(r"[0-9a-f]{32}", record[field]),
              "invalid observed fixture InvocationID")
        value = format(int(record[field][0], 16) ^ 1, "x") + record[field][1:]
    elif case == "wrong_unit":
        record, field, value = changed["manager"], "Id", _OTHER_UNIT
    else:
        record = changed["grant"]["namespaces"]
        kind = "mnt" if case == "wrong_mount_namespace" else "net"
        field, value = "selected_" + kind, record["host_" + kind]
    _need(record[field] != value, "fixture rejection must change one selected field")
    record[field] = value
    return changed


def _metadata(info):
    # Exclude all timestamps: reading changes atime, and lock-restore callers
    # may intentionally preserve an original inode across a rename.
    return dict(type=stat.S_IFMT(info.st_mode), dev=info.st_dev, ino=info.st_ino,
                uid=info.st_uid, gid=info.st_gid, mode=stat.S_IMODE(info.st_mode),
                nlink=info.st_nlink, size=info.st_size)


def state_snapshot(root):
    """Return complete relative-path metadata and file hashes, without output.

    Include the root as '.', empty directories, hidden files, and nonregular
    entries. Never follow symlinks or read special files. This is an internal
    comparison of quiescent disposable STATE, not a production custody guard.
    """
    root = Path(root)
    _need(stat.S_ISDIR(root.lstat().st_mode), "fixture STATE root is not a directory")
    snapshot = {}

    def visit(path):
        before = path.lstat()
        row = _metadata(before)
        if stat.S_ISREG(before.st_mode):
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                _need(_metadata(os.fstat(fd)) == row, "fixture STATE changed during snapshot")
                with os.fdopen(os.dup(fd), "rb") as stream:
                    row["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
                _need(_metadata(os.fstat(fd)) == _metadata(before),
                      "fixture STATE changed during snapshot")
            finally:
                os.close(fd)
        elif stat.S_ISLNK(before.st_mode):
            row["target"] = os.readlink(path)
        snapshot[str(path.relative_to(root))] = row
        if stat.S_ISDIR(before.st_mode):
            for child in sorted(path.iterdir()):
                visit(child)
        _need(_metadata(path.lstat()) == _metadata(before),
              "fixture STATE changed during snapshot")

    visit(root)
    return snapshot


def assert_refusal(log, result, expected_reason, expected_type=None):
    """Require one exact HOLD and exit status 1, with no success report."""
    _need(type(log) is str and type(result) is dict,
          "invalid fixture refusal evidence")
    _need(result.get("Result") == "exit-code" and result.get("ExecMainStatus") == "1",
          "negative invocation did not fail with exit status 1")
    _need(type(expected_reason) is str and expected_reason and
          not any(character in expected_reason for character in "\r\n"),
          "invalid expected fixture HOLD reason")
    _need(expected_type is None or
          (type(expected_type) is str and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", expected_type)),
          "invalid expected fixture exception type")
    lines = log.splitlines()
    holds = [line for line in lines if line.startswith("ZOG_ARCHIVE_RECOVERY_HOLD")]
    _need(len(holds) == 1 and holds[0].startswith("ZOG_ARCHIVE_RECOVERY_HOLD "),
          "negative invocation must report exactly one recovery HOLD")
    name, separator, reason = holds[0][len("ZOG_ARCHIVE_RECOVERY_HOLD "):].partition(" ")
    _need(separator and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name)
          and reason == expected_reason and (expected_type is None or name == expected_type),
          "negative invocation reported another recovery HOLD")
    _need(not any(line.startswith("ZOG_ARCHIVE_RECOVERY_RESULT") for line in lines),
          "negative invocation reported recovery success")


def assert_signer_key_location(log, signer_source):
    """Retain only the bootstrap's bounded, sanitized frame record.

    Resolve the compound held/named-key predicate in the exact staged
    signer source, never infer a cause from the shared SignerHold text.
    The caller also proves the controlled single-inode substitution.
    """
    prefix = "ZOG_ARCHIVE_RECOVERY_FAILURE_LOCATIONS "
    rows = [line[len(prefix):] for line in log.splitlines() if line.startswith(prefix)]
    _need(len(rows) == 1 and len(rows[0]) <= 32768, "missing unique bounded failure locations")
    record = json.loads(rows[0])
    _need(type(record) is dict and set(record) == {
        "schema", "elapsed_seconds", "cpu_seconds", "exceptions", "chain_truncated"}
        and record["schema"] == "zog-archive-recovery-failure-locations-v1"
        and record["chain_truncated"] is False, "invalid failure location record")
    for key in ("elapsed_seconds", "cpu_seconds"):
        _need(type(record[key]) in (int, float) and 0 <= record[key] < 10000,
              "invalid failure timing")
    chain = record["exceptions"]
    _need(type(chain) is list and 1 <= len(chain) <= 8, "invalid failure chain")
    for error in chain:
        _need(type(error) is dict and set(error) == {"type", "frames", "frames_truncated"}
              and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", error["type"])
              and type(error["frames_truncated"]) is bool
              and type(error["frames"]) is list and 1 <= len(error["frames"]) <= 12,
              "invalid sanitized failure frames")
        for frame in error["frames"]:
            _need(type(frame) is dict and set(frame) == {"file", "line", "function"}
                  and re.fullmatch(r"[A-Za-z0-9_.-]+", frame["file"])
                  and type(frame["line"]) is int and frame["line"] > 0
                  and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*|<[^<> ]+>", frame["function"]),
                  "invalid sanitized failure frame")
    source = Path(signer_source).read_text()
    tree = ast.parse(source)
    guards = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
              and node.name == "guard" and any(isinstance(child, ast.Call)
              and isinstance(child.func, ast.Name) and child.func.id == "need"
              and "identity(_named(fd,KEY,key))==self.pin[\"key\"]" in
                  "".join(ast.get_source_segment(source, child).split())
              for child in ast.walk(node))]
    _need(len(guards) == 1, "pinned signer key comparison unavailable")
    calls = [node for node in ast.walk(guards[0]) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Name) and node.func.id == "need"
             and "identity(_named(fd,KEY,key))==self.pin[\"key\"]" in
                 "".join(ast.get_source_segment(source, node).split())]
    _need(len(calls) == 1, "ambiguous signer key comparison")
    call = calls[0]
    error = chain[0]
    frames = error["frames"]
    _need(error["type"] == "SignerHold" and len(frames) >= 2
          and frames[-2]["file"] == frames[-1]["file"] == Path(signer_source).name
          and frames[-2]["function"] == "guard"
          and call.lineno <= frames[-2]["line"] <= call.end_lineno
          and frames[-1]["function"] == "need",
          "signer refusal did not reach pinned held-key custody comparison")
    return record
