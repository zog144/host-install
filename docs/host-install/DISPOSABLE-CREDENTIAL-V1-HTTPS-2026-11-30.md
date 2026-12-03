# #47 — separate-process disposable credential-v1 launcher

Test-only successor to host-install PR5 at 7fc1e23d15322f36d7e3ca36909bd878ff05972b. No installed production module or flag is changed. Read alongside the joint station-access PR11 comment 7243866618. This launcher is a bounded synthetic test, not a service, activation mechanism, general credential exporter, real authorization issuer or native acceptance.

## Selection and execution

Use a disposable machine, not the issuer or Command Center. Build ordinary, noneditable wheels from the exact selected sources in the workflow. The station (22c17b34), original receiver (7cea0733), host-install (7fc1e23d), host-identify (4a176373), owner policy (e4aca5ae) and station network policy source (a271500f) remain pinned. This lane explicitly selects the box-control 73d64fb8 / image-build 1f07e83d source pair independently tested for #54, not the earlier source-test aggregate. This is a proposed disposable tuple, not an implicit update of the previously accepted Work selection; station-access and root-control must review. Historical station METADATA still requires host-identify 0.3.4, whereas its reviewed canonical code selects 0.3.5. No pip-check-clean or authenticated complete runtime closure is claimed. Record exact wheel hashes and independently verify the complete protected runtime before Work. The launcher checks critical installed source Git blobs, RECORD hashes and root-owned ancestry before imports; this is not a complete pre-import/ELF attestor. CI dependencies are resolved in the disposable build and hashes printed; not a reproducible native release.

Use the CI recipe, install the test script as root-owned 0444 in the protected test runtime. Run as root with a fresh private network namespace containing only loopback:

    sudo unshare --net --mount --propagation private /bin/sh -ec '
      /usr/sbin/ip link set lo up
      exec /var/lib/zog-credential-v1-test-runtime/bin/python -I -B /var/lib/zog-credential-v1-test-runtime/launcher.py --disposable --case receipt-before-commit
    '

Select one of receipt-before-commit, receipt-after-commit, cancel-before-commit, cancel-after-commit. Each creates a fresh synthetic identity, installation and STATE; there is no reset inside one case. The root parent makes its own protected disposable /run directory, TLS CA and loopback certificate, station authorization and receiver key. All children exec fresh isolated interpreters; ingress UID/GID 65534 with no supplemental groups, broker root, receiver root, separate snapshot process. Actual TLS requests Session with explicit CA, actual station ingress application and actual broker frame/Unix SO_PEERCRED, real Django migration and SecurityGate/SQLite, real canonical signatures and receiver operation/ledger, original root-control private-FD writer and protected file readback. The listener is fixed loopback and retained across process restart, no proxy or redirected real origin. The runner discards inherited environment; no caller-selected credentials, DB, project or real endpoint. The synthetic token is fixed inert data, and no real vault or provider is contacted. The process-local test seam selects only the generated signed test authority and synthetic local admission; it does not attest real station operator approval, managed identity admission, execution grant, actual production signer/vault or service fencing. The receiver's LIVE_NETWORK_ACTIVATION remains false; a private object sentinel substitutes only the fixture admission in that process. Station settings are changed in memory only in the disposable broker; installed flags remain false. No production settings edits or installation instructions.

The fault matrix uses actual ORM save followed by exception within the transaction (before commit) or drops the actual broker result before TLS response (after commit). Cancel cases discard the committed delivery reply, no FD installation. Restart broker, ingress and receiver process with original database and receiver records; compare original terminal ID/payload, fresh nonce, committed vs rolled-back first nonce, actual one vault read, one signed delivery, one or zero FD installs, repeat acknowledged recovery no POST. Verify protected credential target DAC and no plaintext/base64 in station and receiver nonsecret records. Parent reports only sanitized counters and IDs. Children are terminated and fixture directory removed after the case. CI runner output should not contain token/key bytes. Reboot, delayed expiry/revocation, additional torn-write cases, full protected attestor, production systemd socket activation and independently protected roles/VMs are separate Work matrix gates; this launcher is not their acceptance. Work must not use /run for reboot persistence or simply rerun a new blank fixture to claim retained-history recovery. A reviewed persistent fixture extension is necessary for reboot. No live service, certificate, DNS, signer, credential or cloud actions.

## 2026-12-01 persistent fixture and offline bundle successor

The original four ephemeral cases remain available. The new explicit
--fixture-id <32 lowercase UUID hex> selects a fresh protected directory
under /var/lib/zog-cv1-fixtures, never a real credential Project. It retains
the synthetic test keys, station DB, receiver operation, original locks,
ledger, target (when installed), and counters after the terminal reply loss.
Only the selected test children are stopped; the socket and ready marker
are removed, all retained files and directories synced, and an immutable
checkpoint records file hashes, inode/DAC identities, original operation
and boot identity. Preserve the returned checkpoint SHA outside the fixture.
The parent lock excludes a competing launcher. No persisted fixture or
synthetic keys are uploaded in CI.

Use the exact launcher from the verified offline bundle in a disposable
private network namespace, with --disposable --case receipt-before-commit
--fixture-id <new-id>. For resume after an authorized reboot, same case and
ID, --resume-checkpoint-sha256 <original returned digest> --require-reboot.
The same loopback port and original TLS/authority/host keys are reused;
no receive/delivery/FD installation occurs in the resume branch.
A changed byte or inode, wrong digest, same boot under the reboot gate,
missing lock, or prior resume intent/completion refuses continuation.
The resume intent is written before starting the children; interruption
after that point remains HOLD for separate supported reconciliation,
not automatic replay. Do not remove markers or rewrite fixture data to
force progress. The existing synthetic authorization expires after one
hour and TLS cert after two hours; normal reboot recovery must fit that
window. Expiry/revocation test transitions and torn-record fault injection
still need the joint reviewed test extension. No authority refresh or
lifetime extension is implicit. This is not production STATE attestation.

CI publishes disposable-credential-v1-offline-runtime, containing only
original source-test wheelhouse, exact launcher, bundle verifier,
runner installed file inventory and SHA256/size manifest. Verify the ZIP
digest and independently published manifest SHA before use, run the
reviewed verifier from trusted source with Python -I -B -S (not an
unverified script extracted from the ZIP). Install offline into the
selected disposable runtime using the reviewed workflow's --no-index
--no-deps --no-compile policy, after independent target interpreter,
loader/ELF, wheel and installed RECORD/custody readback. The runner
installed inventory and interpreter digest are reference observations,
not proof of identical native bytes or a complete portable interpreter.
The artifact is intentionally a wheelhouse, not a relocatable venv or a
production capsule. Historical station metadata exception remains scoped.
Never install on the real issuer or Command Center. CI tests separate
process and namespace resume, same-boot refusal and second-resume refusal;
actual reboot and the remaining expiry/revocation/interrupted-record
matrix are Work gates, not claimed by this source test.

## Fresh persistent validity selection (2026-12-03)

Fresh persistent terminal fixtures require an explicit `--fixture-validity-hours`
integer from 2 through 72. This is a proposed disposable-only bounded range,
not an owner-approved duration. CI uses 24 hours as a test value; Work must
obtain the owner's chosen duration before creating fresh fixtures. Signed
authority and local approval expire at the same original deadline, both TLS
certificates one hour later. Ephemeral cases retain their original one-hour
authority and two-hour TLS validity, including all expiry/revocation tests.
Request/delivery/cancellation protocol lifetimes are unchanged. The checkpoint
output exposes all three absolute Unix-time deadlines. Resume rejects any
validity override, checks original retained file hashes and launcher identity,
and refuses expired authority/local/TLS before writing resume-intent. Do not
edit old checkpoints or regenerate their signed authorization, local approval,
TLS files, keys or receipt. Old expired fixtures remain evidence only. A new
fixture requires a new identity, fresh reviewed launcher and separate reboot
authorization; no live activation.
