# Task #41 — retained identity consumption candidate

Source-only successor to PR #36; **no native admission authority**. The original retained legacy completion schema and launcher remain unchanged. This candidate defines a distinct `zog-retained-managed-identity-consumption` v1 receipt. It is not a fresh initialization receipt.

The independently reviewed plan selects the complete schema-2 nonresident installation, explicit existing bootstrap and migration operation, installation and STATE volume/partition/filesystem IDs, authorization ID, original Host UUID/fingerprint and public key, independent station authority/registry/origin/signer, selected move method and original closed identity witness. The root-owned plan SHA must be independently selected. The station expectation uses the same fields as host-discover PR #11.

Before migration, the original service UID/GID reads its own key under key.lock and signs domain-separated canonical plan/witness evidence. After completion, the selected 970:970 service account signs the exact final witness and complete journal SHA. Root never opens key bytes for reading. The root-only issuer validates both proofs against the original independently selected Ed25519 public fingerprint, root record custody, closed completed journal, selected STATE directory FD and exact installation binding. Same-device rename requires equal directory and file inodes. Cross-device copy requires distinct devices and new inodes, equal nonsecret file-content witnesses and the same key proofs. Unknown files, symlinks, hardlinks, wrong owner, incomplete journal, wrong station or source and substituted key hold. No fresh key or prepared-key/initialization marker is created.

Receipt publication is create-only, root:root 0600 using state_io.publish; callers must use the protected installer operations lock. Root admission revalidates exact original plan/journal, proofs, receipt, current verified STATE and stable key/binding/lock/CA metadata before passing two read-only descriptors to the service. The service rechecks the canonical identity path and actual private key fingerprint before returning a key. Role sidecars can change after commit without becoming lifetime identity pins.

## Remaining integration and authority boundaries

These are **source primitives and fixtures**, not the completed native migration owner. The candidate journal is a proposed distinct schema, not evidence that PR #36's old journal has completed. Never generate a fake journal/receipt from legacy migration evidence. Host-identify Regular should review the proof and loader boundary and determine the appropriate shared owner module; host-discover Regular must consume the distinct retained-receipt path rather than invoke fresh initialization. A protected root-owned launcher/listener must authenticate exact selected native records and fixed descriptors, hold the installer operations lock and verify both source/final service fencing and final installation transition. No root-record path or approval supplied by unprivileged clients. PR #36's native executor has not been changed. Cross-filesystem migration still needs a separately reviewed no-replace copy transaction, crash/rollback and source retention; the test uses a disposable copy across real devices, not that production executor. Source and destination private-key access must stay under the selected service identity (or separately reviewed protected descriptor transfer when owners differ). #35 supplies actual Host/key/station/STATE values and layout; no candidate-specific values are hard-coded here. Mounted STATE vs directory boot dependency and protected listener composition, package/RECORD attestation, and managed session tests remain separate source/native gates.

Queue behind this task: #44 separate Boot A/Resident B consumer dispositions; #45 production receiver pre-import runtime verification (does not block #40's separately verified disposable test). No background work or native changes.


## Implemented protected retained admission transport (task #42 companion)

Existing `state_admission.observe(context)` now selects the distinct retained
path when the committed installation operation is migration. The root
supervisor and the service consumer see the same nonauthorizing projection.
The fixed `/etc/zog/host-install/managed-retained-selection.json` must be
independently provisioned root:root 0444, canonical JSON:

```json
{"schema":1,"kind":"zog-managed-retained-selection","migration_id":"<approved UUID>","plan_sha256":"<approved canonical plan SHA256>"}
```

The independently pinned managed station binding remains a distinct 0444
record. The root-owned operations directory on verified STATE contains
`retained-managed/` mode 0700 with exactly `plan.json`, `journal.json`,
`source-proof.json`, `final-proof.json`, and
`retained-managed-identity.json` (all root:root 0600 single-link canonical
records). No pending or foreign entry is accepted. Both the new typed
observation and descriptor request share the existing operations lock,
check the prepared STATE layout, select these fixed records, revalidate the
complete journal, public proofs, immutable receipt and live key witness,
and finish both readbacks before responding. Missing selection or retained
records HOLD, not a fallback to fresh initialization.

`state_admission.request_retained_live(context)` is the #42 context manager
yielding exactly `(observation, identity_fd, receipt_fd)`. It uses the
existing protected admission socket with a distinct request kind, actual
kernel peer UID/GID 970:970 and 0:0, a fresh 256-bit nonce, bounded JSON,
exact SCM_RIGHTS pair with CLOEXEC/read-only descriptors, no untrusted
argv/path selection, receipt/STATE/inode binding and descriptor closure on
every exit. The result is a snapshot, not a health lease or authority to
send control requests. Old fresh wire cannot return a migrated receipt.

Source tests exercise real AF_UNIX sockets and actual service UID/GID on
same-device and different-device fixtures, root observation equivalence,
descriptor closure and wrong/missing/excess/truncated descriptor envelopes.
The fixture completion records and copy are synthetic; the actual native
migration executor, fenced copy/rollback and atomic committed configuration
publication are not implemented by this transport. Independent review and
#35 target facts remain required. Never provision the selection or copy
fixture journal into a real Host just to pass admission.
