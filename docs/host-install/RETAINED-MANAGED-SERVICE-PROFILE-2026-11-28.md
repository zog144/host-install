# Task #37 — retained managed service composition

**Candidate only.** The profile selects the unchanged runtime module bytes of
host-discover PR #13 `b9d50712d7b00bd39d90f6eef9e262f2a0697811`
(0.4.14), all 20 modules, and the exact inherited deployment templates.
Host-identify remains `3fd8bd0bf6ae53a2b9f9214b2eac7f2eb2a492f9`.
This branch incorporates corrected host-install PR #55 `73123db7563eead119848d79d1886307bcc9074a`.
The correction requires fresh final-owner proof after interruption and adds
same-inode key substitution regressions. Independent re-review and complete
joint CI remain mandatory before native selection. Do not use historical
predecessor `a784319365ab2e3e0f99389aa3c4d0a96d4e5b36` for final acceptance.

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

## Task #37 follow-up — effective installed launch binding

The former retained `beacon-attest-installed --retained` validates selected consumer bytes, not actual service execution. Its report now explicitly has effective_launch_verified=false; do not accept it alone. The retained profile (both backends, not the historical profile) now uses the selected executable directory's python3 with explicit -I -B and the three absolute console scripts. This is a new unit selection, so previous graph/installed acceptance must be rerun.

Before any activation, independently approve the protected full runtime (including interpreter, standard library, native/transitive dependencies, startup .pth files and bytecode policy), selected exact wheel artifacts and installed RECORD hashes. Install separate wheels noneditable with --no-compile, no unrecorded files. Then use the exact selected Python invocation:
```
/usr/bin/python3 -I -B -m zog.host_install.retained_launch_attestation --policy /protected/approved-policy.json --policy-sha256 <independently-approved-sha256>
```
The policy is root-protected, independently selected rather than derived as approval from current bytes: python (exact lexical path), python_sha256 (resolved binary), python_prefix, sys_path (exact isolated search path), executable_directory, records (host-install, host-discover, host-identify SHA256 of installed RECORD), launchers (three named script SHA256), units (all five exact generated unit SHA256s). No aggregate distribution shortcut. The verifier checks the actual import origins, exact known console wrapper and shebang, unique wheel ownership, entry point metadata, RECORD members/size/hash and no unrecorded companion package members; verifies loaded fragment, exact command argv, user/group, environment and no unreviewed drop-ins or loader environment, re-reads units. It refuses unknown launchers and overrides rather than attempting general systemd syntax interpretation. The attestor itself is not a trust anchor for the already-running interpreter; approve its bytes and full runtime before running it.

Host-discover Regular: rerun joint exact-head test with real noneditable wheels and actual scripts from a protected isolated installation, not renamed/copied test wrappers. Add positive full gate fixture with exact policy (test-only) and effective systemd properties, plus actual mismatched launcher/interpreter/import/companion-wheel cases. Existing disposable graph and source regressions remain; actual systemd 252/STATE/UID and effective execution context still require Work. Verify service-visible paths/mounts, effective manager environment and real process identity/interpreter/imports; no service activation until review of exact revised composition and #35 selected target. This is a strict source candidate, not a native attestation.

### Exact pip 26.2.2 launcher correction (#37)

Host-discover joint CI 46316747595 observed the third console wrapper on all three Python 3.13 launchers: `sys.argv[0] = sys.argv[0].removesuffix('.exe')`. Accept only this exact byte template with the selected lexical interpreter and module. Existing digest, wheel RECORD, import, entrypoint, unit and environment checks remain unchanged. New tests cover all three modules and wrong interpreter/module/body/trailing code/digest. Rerun the genuine two-version installed joint test; no script rewrite, pip downgrade or native approval.
