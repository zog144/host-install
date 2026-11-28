# Task #50 — committed retained managed identity migration

Successor to PR #53. The listener's receipt format and host-identify's existing
legacy contract are unchanged. This is a new, explicitly selected migration
owner; do not apply PR #36's old target UUID, old fixed UID or legacy launcher
to a different Host. #49 service composition and independent source review
may proceed concurrently. No native execution is authorized by this source.

## Native preconditions and selection

Work must independently observe the actual selected Host, legacy
`/var/lib/host-discover/identity`, old UID/GID, exact original public key and
fingerprint, approved Host UUID, canonical final installation bundle,
STATE UUID/PARTUUID/filesystem and station authority/origin/signer.
The existing `zog-retained-managed-migration-plan` v1 binds that final
schema-2 non-resident **existing** bundle, authorization, original witness,
public key and move method. Select rename only when the source and verified
STATE devices match; otherwise select cross-device-copy. Do not invent
these values or derive the station signer from a network reply.

Use root:root 0700
`/var/lib/zog-host-install/retained-managed-selection/` on the original
filesystem, with protected canonical JSON:
- `plan.json` 0600 — exact independently approved plan (external canonical SHA).
- `bundle.json` 0600 — exact final bootstrap/installation/accounts/marker
  bundle bound by the plan.
- `station.json` 0444 — independently selected managed station expectation.

The native owner must separately attest the installed runtime and selected
wheel closure and preserve original unit/config/account evidence. Both
`host-discover.service` and `host-discover-beacon.service` must already be
persistently masked at the root-owned /etc/systemd/system path, inactive/dead,
no job, main/control PID zero. Fence all other writers/autostarts as well;
this command checks those two known service identities and no live processes
with either original or destination UID/GID. It does not itself select a
different account, mask/stop/restart services, mount/format a volume, or
change NSS. Canonical accounts must already match the approved fixed mapping.
The original account's numeric identity is used only inside bounded
non-root key/copy workers. It is not a compiler worker account.

For directory STATE, verify the root filesystem UUID/PARTUUID and no
separate/nested STATE mount. Create the ordinary /state directory only
under that verified root. For mounted STATE, require the exact writable
whole ext4 partition, distinct from root, with no nested mounts and unique
UUID/PARTUUID resolution. Do not fall back from an absent/wrong mount to the
root directory. An independently pinned CA, if specified, must already be
available at the selected protected configuration path.

After independent source/native selection and explicit maintenance approval:
```sh
host-install-retained-migration --apply --approved-plan-sha256 '<approved digest>'
```
The fixed-path root adapter checks approved source key proof before initial
layout/configuration publication, prepares the selected STATE layout and
installation record, publishes the approved canonical configuration with
bootstrap last, and checks exact state/config/account/station evidence again.
Existing foreign records are not overwritten. Incomplete configuration is
not a consumption receipt. Keep both services fenced until the entire
operation and the independently attested managed-beacon/listener composition
are accepted.

## Durable transfer and recovery

The executor holds the native selection lock (original filesystem) and the
existing STATE operations lock (shared by admission). It uses a root-private
`retained-transfer/` directory under operations, fixed intent, source proof,
copy witness (when applicable) and rollback records. No unprivileged path
or arbitrary service account argument. Root observes metadata and public
witnesses only; the source owner reads/copies private bytes in a bounded
forked worker with privilege dropped, unrelated FDs closed, parent-death
signal and deadline. Final owner separately proves the retained key; neither
private bytes nor a private-key hash is returned to the root parent.

- Same device: no-replace atomic rename of the original identity directory
  into protected staging, then exact inode-preserving ownership transition.
  Final no-replace rename into /state/host-discover/identity.
- Different devices: no-replace quarantine of the original directory on
  its original filesystem, in the root-only selection directory's
  `retained-<migration UUID>/original`. Copy every approved file as the old
  service owner into target root-private staging; exact source prefix only
  may resume after partial copy. Verify source/final fingerprint and full
  nonsecret file witnesses, distinct device/new inode proof, preserve
  original source and binding. Only then transition ownership and publish
  final directory. The original is **retained**, not automatically deleted.
- Every rename syncs both parent directories. Retry re-fsyncs both sides,
  verifies original/staged/final witnesses, resumes exact mixed ownership
  and verifies the real key. Protected partial metadata publications resume
  only their exact independently selected prefix; unrelated or inconsistent
  bytes/links/paths HOLD. No replacement, regeneration, or fresh receipt.
- Final evidence is staged privately as `retained-managed-pending/`.
  Exact committed installation/STATE readback precedes completion journal
  and final Ed25519 proof. Validate the full existing PR #53 receipt, then
  atomically rename the five-file record directory to `retained-managed/`
  under the operations lock. This is the admission commit point. The
  listener cannot use pending records. A lost reply or restart after commit
  returns the same verified receipt, not a second migration. The native
  adapter still requires maintenance fencing for an explicit apply retry;
  normal admission uses the read-only listener.

Explicit precommit rollback, under the same independent selection/fences:
```sh
host-install-retained-migration --rollback --approved-plan-sha256 '<same digest>'
```
Rollback first durably records direction; retry cannot switch to apply.
Restore the original exact directory and old numeric ownership by
no-replace rename, prove the original key again, preserve partial/final
copies and staged evidence in protected custody, and publish rollback
completion. No managed admission receipt is published. Rollback leaves
canonical target configuration/layout, new accounts and service masks in
place; restoring the old NSS/configuration/units and allowing old service
start requires a separately reviewed maintenance action. This deliberately
does not undo a committed/admitted migration; after commit use verified
readback, and if a real reverse migration is necessary select it separately.
Unknown or missing evidence remains HOLD.

## Verification boundary

Source CI exercises actual same-device rename, cross-device copy on a
different mounted filesystem (/dev/shm on Linux CI), real old/new UIDs,
actual layout and receipt publication and admission readback; fixture
topology and systemd responses do not claim a native ext4 partition or real
service manager acceptance. Tests cover interrupted move/copy/owner/receipt
boundaries, SIGKILL, incomplete records and rollback, refused foreign
destination, missing fences/config, and existing historical migration
regressions. No real Host key or service was touched in Regular.

Next: host-identify independent source review of exact key proofs and
receipt continuity, host-discover integration/review of the unchanged
receipt interface, and #49's protected service composition. Work must
establish actual #35 target selection, persistently fenced native
account/mount and exact runtime evidence, then run authorized disposable
and selected native acceptance: original UUID/fingerprint retained,
actual storage backing and mount readback, committed receipt admission,
restart/lost reply/reboot, both protected listeners, and managed HTTPS
heartbeat/renewal/reconnect. Do not authorize fresh enrollment, a new
key, production credential delivery or live service activation solely
from this source.


## Independent review correction: fresh proof before irreversible commit

Addresses host-identify review #6100344412. Root witnesses intentionally
omit private-key bytes and cannot detect an equal-sized replacement PEM.
Every precommit attempt now obtains a final-owner signature even if the
pending final-proof/receipt already exists, verifies it against the
approved public key and exact current witness/journal, and requires
deterministic equality with the retained proof. Neither old proof nor
receipt can be rewritten to fit another key. Following receipt validation,
under the same exclusive operations lock, recheck fences/configuration,
selected final path and full witness, obtain another fresh final-owner
proof immediately before the atomic admission commit. This also covers
interruption or substitution after the staged receipt checkpoint.
Cross-device precommit requires the named original custody inode and
original owner to freshly reproduce the original source proof; root
never reads the private bytes.

A committed maintenance retry verifies the historical receipt AND obtains
a fresh final-account proof of the current live witness (allowing only
the existing mutable sidecar policy). The result marks service_key_verified
true only after that worker succeeds. The retained original cross-device
custody is mandatory before commit; postcommit receipt readback authenticates
its historical witness, not current custody presence. This is not permission
to delete the original or operate a second identity. Ordinary root-only
admission observation remains metadata/proof readback with service-key
verification required in the existing consumer.

Rollback now also proves the original key before returning it to its old
path. Same-device altered key causes HOLD, not a false restoration
result; cross-device rollback restores the independently re-proved
original from protected custody, preserving a corrupt destination copy.
Regression exercises same-inode/size/owner/mode replacements at both
final-proof-durable and receipt-staged interruptions, unchanged retries,
actual observer refusal before commit, committed readback substitution,
original copy custody substitution and final-boundary substitution.
No production key read or changed receipt format. All writers must still
be fenced; no protection claim against a concurrent malicious root.
