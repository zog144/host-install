# Task #37 — retained managed service composition

**Candidate only.** The profile selects the unchanged runtime module bytes of
host-discover PR #13 `b9d50712d7b00bd39d90f6eef9e262f2a0697811`
(0.4.14), all 20 modules, and the exact inherited deployment templates.
Host-identify remains `3fd8bd0bf6ae53a2b9f9214b2eac7f2eb2a492f9`.
This branch is based on host-install PR #55 `a784319365ab2e3e0f99389aa3c4d0a96d4e5b36`.
That predecessor has a blocking independent review finding about reuse of a
historical final-owner proof after interrupted precommit apply. **Do not select
this predecessor for final acceptance.** Incorporate the corrected executor
revision after its independent review, re-run the complete joint suite, and
select exact reviewed immutable commits and installed package RECORDs.

## Explicit offline composition

```sh
host-install beacon-stage --discover-source /reviewed/host-discover \
  --producer-source /reviewed/host-install --output /protected/overlay \
  --retained-backend root-directory
host-install beacon-attest-installed --retained --python-executable /usr/bin/python3
```

Use `--retained-backend volume` only for the independently verified mounted
STATE backend. The option selects an offline unit graph, not an authorization
or a claim that the actual mount exists. The manifest binds the selected
backend, all consumer module bytes and staged unit hashes. The staged profile
uses persistent Accept=no admission and supervisor listeners with root-owned
0660 sockets and the canonical service account, the approved-only beacon
command, ordered shutdown, and no prepare/initialize/migration unit or
certificate-assignment signer installation. Directory-backed units have no
state.mount dependency. Volume units retain it. The historical profile remains
unchanged. A different backend/byte selection cannot resume the same overlay.

## After corrected executor and independent review (Work only)

1. Confirm #35 approved Host, fingerprint, installation/STATE IDs, backing
   topology, original and final service identities, station registry/origin,
   independently authenticated station signer and exact runtime package bytes.
   Verify actual source selections, protected wheel RECORDs, interpreter and
   entry points for host-install, host-identify and host-discover. Do not use
   the fixture as authority.
2. Stop and persistently fence every old/new identity writer before the
   separately approved explicit executor operation. Keep legacy beacon,
   experimental managed beacon, old identity-initialize and prepare profiles
   disabled; check their actual enabled/masked states rather than relying on
   the offline manifest. The migration executor publishes the installation,
   STATE layout, independent station binding, selection and committed receipt;
   verify the actual completion, source custody and current service-owner key.
   Do not regenerate a key, initialize a receipt, delete original custody or
   run another enrollment.
3. With both beacon profiles stopped, run explicit
   `host-install beacon-prepare --state-volume-id <verified UUID>`. This
   uses the actual protected retained observation; an incomplete receipt or
   hold must fail and an already operated journal must not be adopted/reset.
   Verify the root provisioning records, supervisor ledger and exact binding.
4. Stage the selected backend, attest installed bytes, verify the final unit
   graph and hashes. Install reviewed files, reload systemd and activate the
   two persistent listeners in the intended graph. Reconcile masks only as
   required for the approved beacon; never unmask an old identity writer.
   Verify actual root socket owner/group/mode, service UID/GID and kernel peers,
   successful receipt descriptor transfer and absence of unintended
   initialization or migration at startup. Run controlled approved one-shot
   under the actual service account with the intended sandbox, then compare
   the current verified binding and receipt with station ManagedAdmission.
5. Clean restart, reconnect and reboot acceptance with exact same identity and
   installation, continued protected epoch/checkpoint and no new enrollment.
   Exercise lost reply and independent signer recovery only via the supported
   reconciliation path. Verify listener shutdown ordering and no FD leaks.
   Native reverse migration after commit remains separately approved; do not
   infer rollback from a successful receipt.

The joint CI invokes the actual executor with disposable same-device and
different-device STATE, interrupts at receipt-staged, rejects admission before
commit, resumes and verifies the receipt, provisions the actual supervisor
through beacon_profile.prepare, and exercises real AF_UNIX peers/descriptors,
UID970 key loading and signed loopback TLS. Native manager fencing, filesystem
inspection and actual station records remain fixture boundaries. Offline
systemd-analyze verifies unit graphs, not PID1 activation. This is not
authorization to touch the selected Host.
