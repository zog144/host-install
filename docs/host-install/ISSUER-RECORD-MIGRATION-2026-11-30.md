# #55 — issuer per-Project record migration, source candidate

Reviewed root-control PR58 exact 106164ae213a168d45de2b654243460e60a9b8bc.
Its closed operation schema, selected receive/cancel/recover request rules,
complete profile/authorization/runtime digest and inode pins, exact writable
scope, and fresh readbacks are acceptable as source predicates, **not** as
native operation issuance or writer-fence proof. Original receiver PR16 and
the #54 relocation verifier (separate review) remain distinct selections.

New internal primitive zog.host_install.issuer_record_migration.execute is an
offline root installer API, not a packaged live migration command. It implements
the previously selected per-Project path migration on the **same filesystem**.
The authority root A must be independently selected and observed, root:root
0700; for an immutable resident installation, the selected durable backing
remains /state/host-install/issuer-credentials with installer-managed projection
at /etc/zog/issuer-credentials. This code does not install that projection,
copy an existing cross-device authority tree, create a lock that did not exist,
or approve the actual backing. Work must return evidence of the actual mount,
persistence, path ancestry and exact root identity. Foreign-kernel/root-backed
installations may use the existing A only after that independent proof. Do
not use a bind mount on the STATE interior or silently adopt old storage.

## Local protected transaction

The independent installer must provision the approved canonical plan and
private per-Project journal on retained backing; the source API receives
already selected authority/journal directory FDs and a separately opened
original ProjectLock FD, plus the canonical plan and externally approved
SHA256. Plan fields: schema=1, kind=zog-issuer-record-migration-v1,
migration_id, Host/installation/STATE UUIDs, canonical Project, authority and
ProjectLock identities (dev/ino/uid/gid/mode), entries for provision_lock,
installed, receiver_lock, ledger, operation (exact original inode, size,
SHA256; absent optional record explicitly null). Both original locks required.
The callbacks verify_backing, verify_fenced and verify_quiescent must be
independently reviewed native checks that raise on any unknown evidence, not
caller booleans. Require exact path-to-FD mapping and protected journal outside
the live authority views, authenticated Host/installation/STATE, no alias or
nested mount, actual retained storage, approved full runtime tuple, persistent
service and job/FD/authority writer fences across all affected Projects; check
actual manager, processes, outstanding jobs and all consumers. A closed
per-Project plan is not itself evidence of a global/shared authority fence.

Under the protected migration lock, open the existing original receiver,
Project, provision locks in the agreed order without creating/truncating
them, and acquire exclusive nonblocking flocks. Read exact file witness on
both old and new names, refusing collisions, symlinks, hardlinks, altered
bytes or inode, absent required lock and pending provisioning/sidecars.
Require no unresolved operation: an existing operation must be the exact
acknowledged terminal v1 record with matching ledger; a ledger without an
operation must have no requests. The independent quiescence callback also
uses exact selected protocol and local installation validators, compares
the retained authority/owner/credential disposition, and excludes all
competing writers; do not infer trust from JSON shape. Never read DNS
credential bytes. Fresh installation with no legacy locks needs a distinct
provisioning transaction.

Publish immutable journal intent before creating K directories; pin their
inode identities before first rename. Each existing record is moved by
Linux no-replace renameat2, fsync both parents, no copy. Interrupted retry
reads actual approved inodes on exactly one side and resyncs both parents;
duplicate or unknown records HOLD. Publish epoch.json atomically only when
all exact records are at selected names. A lost reply can verify the exact
completed epoch, never rewrite it. Unused private journal staging files
remain for later owner-verified cleanup. Explicit precommit rollback records
direction first, renames in reverse, preserves original lock identities and
bytes, and publishes rollback.json. Once epoch committed or records advanced,
no restore of stale records; a separately authorized forward/reverse
migration would be required. Retain empty private destination directories
on rollback; no deletion or recreation of lock inodes.

## Installer/supervisor acceptance still needed

1. Native maintenance owner establishes persistent exclusion of all old
   consumers (including ones that used O_CREAT) and both new dispatch and
   shared authority writers. Install the exact successor atomically under
   this fence; a protected epoch must be consumed by the trusted supervisor
   before issuing any operation selection. No active old and new tuples.
2. Independently verify actual per-Project/Host/installation/STATE/fingerprint,
   grant and storage identity, runtime approval bytes, current local
   profile/binding and independently verified signed authority. Generate
   canonical scope v1 selection with actual migrated directory/lock inodes,
   exact DNS and Project identities and exact request for cancel/recover.
   Do not let receiver-generated values select authority. Ensure actual
   Project path satisfies scope.parse; do not widen path exclusions just to
   pass a fixture. Native path choice is not yet observed.
3. Implement a trusted live read-only directory-view installer (no
   file-only binds of replaceable authority, no whole host tree). Reopen
   current bytes after replacement. All local authority publishers/revokers
   and affected owner/policy/grant writers must serialize check+commit with
   original provision locks; shared changes coordinate all affected locks.
   This cannot be proven merely by observing a receiver reread. Existing
   predicates and private namespace writable bind tests are necessary but
   do not install this native writer fence or operation dispatcher.
4. Verify reboot/mount and retained original inode contention, run supported
   recovery at each interrupted stage, exercise both rollback and refusal
   of advanced state. Verify selected authority replacement/revocation in
   a running receiver through actual selected views; verify independent
   station checks, no re-delivery or new credential transfer on uncertainty.

Source CI uses actual disposable files, root-owned metadata, separate-process
flocks and abrupt fork exit; exact selected protocol ledger validation and
scope source; independent root-control signed authority and actual disposable
mount tests are rerun. Test callbacks model native backing/fence and
quiescence gates; no actual native issuer or production signer, approval
issuer, authority writer, read-only views installation, service or verity
execution is authorized. LIVE_NETWORK_ACTIVATION remains false.
