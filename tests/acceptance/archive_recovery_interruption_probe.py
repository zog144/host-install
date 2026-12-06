"""Fixture-only CPython 3.12 interruption at selected real code boundaries.

No application/signer/role code replacement or rehash of critical companions.
An independently selected bootstrap installs local monitoring events on the
exact staged production function, then exits without unwinding at a known
completed write or immediately on either side of the terminal owner rename.
This is process interruption, not a power-loss/durable-volume test.
"""
import json
import os
from pathlib import Path
import sys

CASES = {
    "challenge_saved": ("site/zog/host_install/archive_ack_recovery.py",
                        "ObservationJournal._begin_locked", "return", 1),
    "sequence_reserved": ("archive_provider_signer_journal.py",
                          "SignerJournal._publish", "return", 1),
    "signature_published": ("archive_provider_signer_journal.py",
                            "SignerJournal._publish", "return", 2),
    "owner_accepted": ("site/zog/host_install/archive_ack_recovery.py",
                       "ObservationJournal._accept_locked", "return", 1),
    "before_terminal_rename": ("site/zog/host_install/archive_terminal_recovery.py",
                               "publish_exact", "before", 2),
    "after_terminal_rename": ("site/zog/host_install/archive_terminal_recovery.py",
                              "publish_exact", "after", 2),
}
PLAN = "fixture-interruption.json"
EXIT = 74
TOOL = 3


def install(supervisor, root, selected, digest):
    """Only the disposable owner may select a cut for this actual invocation."""
    plan_path = supervisor.APPROVAL.parent / PLAN
    if not plan_path.exists() and not plan_path.is_symlink():
        return
    raw = supervisor.read_file(plan_path, private=True, limit=4096)
    plan = json.loads(raw, object_pairs_hook=supervisor.unique)
    supervisor.exact(plan, "schema case pid invocation_id selection_sha256")
    supervisor.need(supervisor.canonical(plan) == raw and
        plan["schema"] == "zog-archive-fixture-interruption-v1" and
        plan["case"] in CASES and plan["pid"] == os.getpid() ==
        selected["grant"]["process"]["pid"] and
        plan["invocation_id"] == os.environ["INVOCATION_ID"] ==
        selected["grant"]["process"]["invocation_id"] and
        plan["selection_sha256"] == digest,
        "foreign fixture interruption selection")
    suffix, function, event, occurrence = CASES[plan["case"]]
    target = root / suffix
    supervisor.need(str(target) in selected["grant"]["runtime"],
                    "fixture interruption target not selected")
    line = None
    if event != "return":
        lines = target.read_text().splitlines()
        matches = [i for i, value in enumerate(lines, 1)
                   if value.strip() == "os.replace(temp,name,src_dir_fd=fd,dst_dir_fd=fd)"]
        supervisor.need(len(matches) == 1 and
            lines[matches[0]].strip() == "receiver._named_fd(fd,name,member)",
            "terminal rename boundary differs")
        line = matches[0] + (event == "after")
    monitor = sys.monitoring
    events = monitor.events
    monitor.use_tool_id(TOOL, "disposable-archive-interruption")
    seen = 0

    def cut(code, location):
        nonlocal seen
        seen += 1
        if seen != occurrence:
            return
        # Only location/selection metadata; never frame locals, return value,
        # signed ACK, receipt bytes or key contents.
        print("ZOG_ARCHIVE_INTERRUPTED " + json.dumps(dict(
            case=plan["case"], pid=plan["pid"], invocation_id=plan["invocation_id"],
            selection_sha256=digest, file=target.name, function=code.co_qualname,
            event=event, occurrence=seen, location=location),
            sort_keys=True), flush=True)
        os._exit(EXIT)

    def returned(code, offset, _value):
        cut(code, offset)

    def on_line(code, lineno):
        if lineno == line:
            cut(code, lineno)

    def start(code, _offset):
        if code.co_filename != str(target) or code.co_qualname != function:
            return monitor.DISABLE
        monitor.set_local_events(TOOL, code,
            events.PY_RETURN if event == "return" else events.LINE)
        monitor.set_events(TOOL, 0)

    monitor.register_callback(TOOL, events.PY_START, start)
    monitor.register_callback(TOOL, events.PY_RETURN, returned)
    monitor.register_callback(TOOL, events.LINE, on_line)
    monitor.set_events(TOOL, events.PY_START)
