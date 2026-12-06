"""One fresh disposable STATE binding per interruption; actual PID1 retry.

No journal repair, retirement, pin replacement, signature replay or delivery
retry. An unsupported pending transition must remain HOLD.
"""
import json
import pwd


EXPECTED = {
    # (reserved high water, signature count, accepted count, pending,
    #  owner phase, terminal owner temporary file)
    "challenge_saved": (0, 0, 0, True, "installing", False),
    "sequence_reserved": (1, 0, 0, True, "installing", False),
    "signature_published": (1, 1, 0, True, "installing", False),
    "owner_accepted": (1, 1, 1, False, "installing", False),
    "before_terminal_rename": (1, 1, 1, False, "installing", True),
    "after_terminal_rename": (1, 1, 1, False, "installed", False),
}


def one_interruption(o, supervisor, staged, argv, delivery_module, case):
    checks = o.load_module("interrupted_checks", o.HERE / "archive_recovery_integration_rejections.py")
    probe = o.load_module("interrupted_probe", o.HERE / "archive_recovery_interruption_probe.py")
    need = o.need
    nobody = pwd.getpwnam("nobody")
    delivery = delivery_module.deliver(o.STATE, supervisor, app_uid=nobody.pw_uid,
        app_gid=nobody.pw_gid, launch_prefix=staged["launch_prefix"],
        runtime_roots=staged["runtime_roots"],
        helper_path=o.ROOT / "archive_recovery_integration_delivery.py", missing_receipt=False)
    prepared = o.prepare_journals(supervisor, delivery)
    o.counts(prepared, delivery, 0)
    owner = delivery["owner_path"]
    ledger = owner / "archive-provider-ledger.json"
    observations = owner / "archive-ack-observations.json"
    signer = o.STATE / "signer/signer-sequences.json"
    intent = owner / "archive-terminal-recovery.json"
    temp = owner / ".archive-provider-ledger.json.terminal-pending"
    initial_ledger = ledger.read_bytes()
    app = o.app_snapshot(delivery)
    initial = checks.state_snapshot(o.STATE)

    def invoke(cut=None):
        o.clear_selection()
        o.reset_failed_if_needed()
        try:
            process, namespaces, values = o.start_waiting(supervisor, argv)
            _, digest = o.selection(supervisor, staged, argv, delivery, prepared,
                                   process, namespaces, values, interruption=cut)
            result = o.finished()
            log = o.invocation_log(process["invocation_id"])
            return process, digest, result, log
        finally:
            o.stop_if_running(o.SERVICE)

    proc, approval, result, log = invoke(case)
    need(result["Result"] == "exit-code" and result["ExecMainStatus"] == str(probe.EXIT),
         "interruption did not exit at selected boundary")
    rows = [json.loads(line.split(" ", 1)[1]) for line in log.splitlines()
            if line.startswith("ZOG_ARCHIVE_INTERRUPTED ")]
    suffix, function, event, occurrence = probe.CASES[case]
    need(len(rows) == 1 and rows[0]["case"] == case and rows[0]["pid"] == proc["pid"]
         and rows[0]["invocation_id"] == proc["invocation_id"] and rows[0]["selection_sha256"] == approval
         and rows[0]["file"] == suffix.rsplit("/", 1)[-1] and rows[0]["function"] == function
         and rows[0]["event"] == event and rows[0]["occurrence"] == occurrence
         and type(rows[0]["location"]) is int
         and not any(line.startswith(("ZOG_ARCHIVE_RECOVERY_RESULT", "ZOG_ARCHIVE_RECOVERY_HOLD"))
                     for line in log.splitlines()), "wrong interruption evidence")
    # Read raw files before any inspect() call can reestablish parent fsync.
    after_cut = checks.state_snapshot(o.STATE)
    raw_signer = json.loads(signer.read_bytes())
    raw_observation = json.loads(observations.read_bytes())
    raw_owner = json.loads(ledger.read_bytes())
    high, signatures, accepted, pending, phase, has_temp = EXPECTED[case]
    need(raw_signer["high_water"] == high and len(raw_signer["events"]) == high
         and sum(e["ack"] is not None for e in raw_signer["events"]) == signatures
         and [e["payload"]["sequence"] for e in raw_signer["events"]] == list(range(1, high + 1))
         and len(raw_observation["events"]) == 1
         and raw_observation["last_accepted"] == accepted
         and raw_observation["events"][0]["status"] == ("pending" if pending else "accepted")
         and raw_observation["events"][0]["challenge"]["minimum_sequence"] == 1
         and raw_owner["phase"] == phase and temp.exists() == has_temp and intent.is_file()
         and o.app_snapshot(delivery) == app and delivery["delivery_count"] == 1,
         "interrupted durable/visible state differs")
    challenge = raw_observation["events"][0]["challenge"]
    need(all(e["challenge"] == challenge for e in raw_signer["events"]),
         "interrupted signer challenge differs")
    need((ledger.read_bytes() == initial_ledger) == (phase == "installing"),
         "unexpected terminal owner publication")
    intent_before = intent.read_bytes()
    terminal = json.loads(intent_before)
    need(terminal["receipt_sha256"] == delivery["receipt_sha256"]
         and terminal["receipt"]["receipt_id"] == delivery["receipt_pin"]["receipt_id"],
         "terminal intent does not bind original receipt")
    if has_temp:
        candidate = json.loads(temp.read_bytes())
        need(candidate["phase"] == "installed" and candidate["receipt_id"] == delivery["receipt_pin"]["receipt_id"]
             and supervisor.digest(candidate) == terminal["after_sha256"],
             "pre-rename terminal successor differs")
    # All other original files (including key/pins/locks and app publication)
    # retain identity and contents. Directory sizes may change for new names.
    changed = {str(p.relative_to(o.STATE)) for p in (ledger, observations, signer, intent, temp)}
    need(set(initial) <= set(after_cut) and set(after_cut) - set(initial) <= changed
         and all(initial[name] == after_cut[name] for name in initial
                 if name not in changed and initial[name]["type"] != 16384),
         "interruption changed unrelated retained STATE")
    proc2, approval2, result2, log2 = invoke()
    need(proc2["invocation_id"] != proc["invocation_id"] and
         (proc2["pid"], proc2["starttime"]) != (proc["pid"], proc["starttime"]) and
         approval2 != approval, "retry did not receive a fresh process grant")
    if pending:
        checks.assert_refusal(log2, result2, "pending challenge requires explicit retirement", "ReceiverHold")
        need(checks.state_snapshot(o.STATE) == after_cut, "pending restart changed protected evidence")
        final_high, final_accepted, final_signed = high, accepted, signatures
        outcome = "hold-pending-no-authorized-retirement"
    else:
        need(result2["Result"] == "success", "fresh retry failed")
        reports = [json.loads(line.split(" ", 1)[1]) for line in log2.splitlines()
                   if line.startswith("ZOG_ARCHIVE_RECOVERY_RESULT ")]
        need(len(reports) == 1 and reports[0]["pid"] == proc2["pid"]
             and reports[0]["invocation_id"] == proc2["invocation_id"]
             and reports[0]["selection_sha256"] == approval2
             and reports[0]["result"]["sequence"] == 2
             and reports[0]["result"]["receipt_id"] == delivery["receipt_pin"]["receipt_id"]
             and reports[0]["result"]["receipt_sha256"] == delivery["receipt_sha256"]
             and reports[0]["result"]["redelivery_authorized"] is False
             and reports[0]["result"]["native_accepted"] is False, "fresh recovery receipt differs")
        nonces = o.counts(prepared, delivery, 2)
        need(nonces[0] == challenge["nonce"] and nonces[1] != nonces[0]
             and not temp.exists() and json.loads(ledger.read_bytes())["phase"] == "installed",
             "retry reused nonce or failed terminal commit")
        signed_after = json.loads(signer.read_bytes())
        observed_after = json.loads(observations.read_bytes())
        need(signed_after["events"][:1] == raw_signer["events"] and
             observed_after["events"][:1] == raw_observation["events"],
             "retry rewrote first signed or accepted event")
        if phase == "installed":
            need(ledger.read_bytes() == supervisor.canonical(raw_owner),
                 "retry rewrote already published terminal ledger")
        final_high = final_accepted = final_signed = 2
        outcome = "fresh-observation-committed"
    need(intent.read_bytes() == intent_before and o.app_snapshot(delivery) == app
         and delivery["delivery_count"] == 1 and delivery["transport_counts"]["sendmsg_calls"] == 1,
         "retry changed original receipt or reopened delivery")
    o.clear_selection()
    o.reset_failed_if_needed()
    print("ZOG_ARCHIVE_INTERRUPTION_PASS " + json.dumps(dict(case=case,
        cut=rows[0], retry_invocation_id=proc2["invocation_id"], retry_selection_sha256=approval2,
        before_retry=dict(signer_high_water=high, signatures=signatures, owner_accepted=accepted,
                          pending=pending, owner_phase=phase, terminal_temp=has_temp),
        after_retry=dict(signer_high_water=final_high, signatures=final_signed,
                         owner_accepted=final_accepted, pending=pending),
        outcome=outcome, original_delivery_count=delivery["delivery_count"],
        native_accepted=False), sort_keys=True), flush=True)
