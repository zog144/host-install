# #18 — receiving-owner ACK recovery, disposable source successor

Base host-install 61357a5dac8467516a4acf1a55a52566b80fc292. This
internal API is not a live transport or an installation/receipt grant.
It is for a fresh isolated synthetic binding, not existing case1/2/3.
Preserve the existing revoked histories and original delivery evidence.
No migration of ack-highwater.json or reconstruction of a missing
journal is authorized by this implementation.

Under the existing owner directory and lock, independently pin the
original directory, lock and marker inodes, original ACK evidence
commitment and archive-only attester public key. A protected native
adapter must additionally check actual retained backing, complete
ancestor and original application-lock identity, current selected unit/
PID/cgroup/socket/runtime and signed authority. It must hold the
application lock through the independent witness and journal acceptance,
with an independently reviewed lock order. Guard callbacks must raise
on unavailable or inconsistent evidence. Their presence is not native
custody proof. This code does not implement the native adapter.

initialize_fresh requires independently proven unused signer history,
an installing single-transfer ledger and no old/uncertain witness
history. Explicitly refuse retained legacy journal. begin stores an
immutable challenge nonce and current policy, signed authority and
owner ledger commitments before releasing the owner lock. accept
verifies the exact still-current context and the selected signed ACK;
one atomic file replacement publishes the full signed audit and
accepted high-water together. On uncertain process loss, inspect
reopens exact state and syncs the containing directory. A pending
challenge may be explicitly retired (never clear a nonce manually),
then a new challenge selects a fresh nonce and minimum sequence above
accepted high-water. A signer must reserve its own strictly monotonic
sequence durably before signature publication; burned sequence gaps
are valid, reuse is not. Old signatures cannot satisfy a new nonce.
Keep all accepted and retired events (bounded 32; exhaustion HOLD).
Do not trim/reset the history or adopt a missing ledger. Physical
rollback protection relies on independently protected custody; this
is not tamper resistance against a malicious root.

Terminal receipt handling is still a separate operation. The journal
does not call record_receipt, write a secret, or resend an FD. After
interruption the owner may inspect retained phase/receipt and obtain
a fresh witness; if installing remains uncertain, HOLD until a
supported guarded terminal reconciliation is accepted. Never use an
old accepted ACK as a promotion token. The test uses a synthetic
independent receipt callback and actual atomic ledger rename to
distinguish retained installing from exact installed; not an approved
native terminal recovery adapter. Do not call the journal inside
record_receipt's already-held lock; integrate under the existing lock
scope or use a separately reviewed transaction.

Stage 0 outstanding: root-control durable signer reservation and
signature recovery, protected launch/runtime closure, original app
lock and STATE backing guards, actual readiness and process/socket
identity; archive-mirror Work harness must use those exact reviewed
interfaces and add the new challenge/retirement semantics, authority
advance and fault hooks. Actual application pending/secret/metadata
publication recovery stays explicit HOLD unless the app owner supplies
an authenticated safe transition. No repetition of completed #18
transfer/reboot/revocation tests, no live start, no native permission.


## Selected STATE and application-lock guard

New internal StateLockCustody takes an independently pinned exact path and
inode map for root, every ancestor, STATE, owner directory and original
application lock, the independently approved digest, selected nonroot
app UID/GID, and a required trusted backing observer. It opens all paths
descriptor-relatively with no symlinks, requires protected DAC and the
original single-link private app lock, checks Linux opened mount IDs and
root-directory vs partition selection, excludes nested mounts, and
reopens names to detect same-inode mount substitution. Never derive the
approval pin from an untrusted current path. Actual installation/STATE
UUID, filesystem and original physical backing proof must be supplied
by the native observer; per-boot mount IDs are not persistent evidence.

ObservationJournal can take this custody object. Combined observe()
holds owner directory/lock then original app lock across durable challenge,
independent attester callback and atomic accepted audit/high-water.
Split begin/accept remain only old synthetic fixture interfaces and
are refused when selected custody is present. Attester must not acquire
the held locks a second time. An interrupted signer leaves a durable
pending challenge; inspect and retire before a fresh observe. Owner
canonical request row, delivery, phase and receipt ID must agree on
readback; no terminal promotion is inferred from an accepted ACK.
Retained exact original app lock and backing guards and fresh live
process observation are required, not user booleans. The native caller
must ensure all writers and signers respect the same lock ordering,
and use independently authenticated, current process/authority and
backing observers. The fixture tests real disposable root-owned
ancestors, app-owned lock contention and inode substitution with
synthetic backing and signer. They do not prove physical EBS/STATE,
full runtime, signer sequence recovery, or interrupted app publication.
No old history migration or fixture start.


## 2026-12-02 — signer and original terminal receipt integration candidate

Selected root-control signer 798eb89ad7fa6dfc204af5621ccbff654789261f.
Sequence reservation and recovery source review scoped ACCEPT; signer
actual synchronized-temp descriptor publication and independent
signer directory/lock/key backing adapter remain root-control HOLD.
The receiver now joins its actual held root, lock, marker, ledger and
journal reads and synchronized publication descriptors to the same
selected STATE mount. Named read/write entries are reopened for exact
inode and mount comparison, and temp write FD remains open through
rename and file/parent readback. No unlink-by-name of uncertain temp.
The app lock's original parent fd and check of each actually opened
app member are available only within the held owner/app scope.

observe_signer() supplies the root-control journal with callbacks for
exact durable pending challenge, original owner state, independently
current signed authority/runtime and previous closed nonce. Signer
lock comes last. Recover a complete pre-rename signer successor with
recover_signer_publication(), which checks exact event context and any
signature before retiring the pending receiver nonce; no signature
replay. If a visible signer publication is already durable, inspect
and explicitly retire the pending nonce under the reviewed owner
procedure. Partial/foreign successor or changed context HOLD.

archive_terminal_recovery.recover() is a fresh isolated binding
candidate, not a legacy history migration. Takes the independently
approved SHA256 of an existing canonical original protocol receipt,
original request and signed delivery (hash must match original retained
envelope commitment); reads the actual receipt from the selected app
directory descriptor. No credential envelope or plaintext persisted
in the terminal intent. The trusted archive-mirror adapter must verify
original request, receipt provenance and actual application publication
using the held app directory and each actual member descriptor. Missing,
ambiguous or unverified app publication holds. No synthetic receipt
construction by installer. Owner terminal intent commits exact receipt
and pre/post canonical owner hashes. Complete exact pre-rename
successor may be synced and published using the same open fd; incomplete
or foreign temporary remains HOLD. Fresh signer observation in each
recovery call, including after visible terminal rename, mandatory.
Existing committed receipt and inode are not rewritten. No historical
ACK promotion, no nested record_receipt(), no FD redelivery. Revoked or
superseded installing state refuses commit. An old installed owner
ledger lacking this original intent is not silently adopted.

Physical backing, actual attester key descriptor, selected process and
loader custody, authority writer fencing, and archive-mirror's supported
application-side pending/secret/metadata/tombstone reconciliation remain
separate independent gates. Tests use actual disposable filesystem and
locks, selected root-control signer code and synthetic key/application
witness/backing. No native acceptance or fixture start.


## Corrected v2 signer successor

Repin exact root-control 363d0ce2f42c41589f8a42e2ee65902fa8527b7e. The installer binds the actual held signer STATE descriptor and each directory, lock, key and journal member mount/device to the existing held owner STATE. The independently approved signer pin and independent descriptor-aware backing and uniqueness observer are required; no v1 fallback. The installer constructs a per-call signer adapter, not a new key or journal. The independent witness callback for this new integration returns the exact unsigned observed payload, not a separately signed ACK. The trusted adapter checks exact original/current payload, signs using the selected actual held raw key descriptor, and checks named inode, public identity and metadata around signature. Only the four live scope descriptors are retained between signer callbacks, never a closed temp member. The signer still independently validates its durable signature and sequence. This is an offline source contract proposal requiring root-control independent review, not authority to give an installer or application process a real key.

Archive-mirror has not yet supplied a selected application recovery adapter. Existing terminal tests therefore still use a synthetic application witness under the original lock. Do not claim application recovery acceptance. The app owner must return authenticated original receipt, exact pending/secret/metadata/tombstone reconciliation, and held-descriptor witness under the same scope. Retain prior v1 signer histories untouched. Actual STATE/key provisioning, custody, runtime and authority writer fencing remain native HOLD.


## 2026-12-03 — exact original archive writer integration

Archive-mirror PR6 be7581dc767377117e442289b1e6b097bd2f41de
is selected for the combined source tests. The supported
`archive_terminal_recovery.recover()` entry point uses
`application_publication_recovery.verify_original_publication` directly;
it no longer accepts a caller-supplied application callback. The internal
`_recover` seam is retained only for isolated earlier owner-journal
regression tests. This remains a fresh isolated binding, not native approval.

StateLockCustody requires the independently retained original pin to name
the exact app-owned `provider-credentials/original-application.lock`
empty, private, regular single-link inode. Existing pins naming any other
lock HOLD; do not silently regenerate a pin from the current path.
The actual flocked descriptor is forwarded from hold() through _locked()
as guard.app_lock_fd, together with its held parent directory and member
checks. Owner -> app -> signer ordering is unchanged. The original scope
is independently checked against the retained evidence/current authority
before the application callback; the original delivery determines the
receipt filename. The owner must supply the original independently
retained SHA256 from outside the application tree. No pin from a first
recovery-time lookup, no synthesized receipt or second FD.

If interrupted before the actual writer publishes the receipt, the
installer holds the installing owner row and marker; it must not
reconstruct the receipt or promote the journal. After publication, the
real application callback authenticates original secret/metadata/receipt,
checks the matching pending marker and absent revocation, retires only
that marker and re-verifies under the same original writer lock. The
receiving owner still requires a fresh independently guarded signer
observation and commits exact terminal intent and owner state. No
credential bytes go in recovery evidence or logs.

Combined fixture: one actual sealed memfd delivered to an app process
running as UID/GID 993; original application writer exits before or after
receipt publication; parent retains the receipt digest from the original
publication event in a synthetic owner-only channel. Real app files,
receipt, lock, signer and recovery; synthetic role/configuration, authority,
live observation and physical backing. Negative tests cover wrong receipt
digest, foreign pending marker, replaced lock inode and historical lock
name. A separate actual signed revocation writer waits on the same inode
while recovery holds the lock and completes after release. No additional
FD may be allocated or writer called on recovery/retry. The fixture does
not prove the native original owner receipt-pin transport or establish a
live key, STATE, process or runtime binding. Those and independent
archive/root-control review remain gates. Existing historical cases
without the original receipt/pin remain HOLD.


## Restricted archive ACK recovery role (2026-12-03, source candidate)

The current [runtime verification traversal](archive-recovery-runtime-verification.md)
shares directory handles within each scan while retaining every complete byte hash.

Root-control PR31 custody decision 7389505527 selects a short-lived,
owner-approved root-control-managed process. The internal fixed entrypoint
`zog.host_install.archive_ack_recovery_role.run_selected` takes only the
trusted supervisor's selected context, not CLI arguments, arbitrary key
path, callback payload or caller-selected signer. The immutable grant
binds the actual PID/starttime/boot/invocation/cgroup, executable and
command-line digest, root identity, capability set, namespaces, selected
runtime-file inventory and independently approved unit digest, plus
owner/STATE/v2 signer pin digests, public fingerprint, original request
and delivery, current policy and signed authority, receipt pin and
receipt digest. The grant expires within fifteen minutes and a process
may execute only one selected operation. This is a proposed bounded
source contract, not an owner-approved native runtime.

Recheck role identity/runtime before signer construction and around
actual signer descriptor custody and witness. The fixed witness builds
the exact installed ACK domain only after the terminal recovery code
independently checks actual original app files under the existing owner
-> app -> signer lock order. No generic sign API or new RPC. The public
terminal recovery convenience function from the previous source slice
is now private (_recover_original); previous isolated journal regressions
use private seams. This does not restrict arbitrary privileged Python
imports. Root-control MUST provide the dedicated supervisor launch,
pre-import full runtime/ELF closure and effective unit attestation,
minimal exact capability allowlist, no-fork/exec/trace and no-dump
sandbox, and exclude key directory/fds/process memory from general
installer, sender, application and other ordinary root roles. A root
process with unrestricted filesystem or ptrace access is NOT isolated
by this source or root DAC. Supervisor/administrator remain TCB.
No native execution until these constraints and actual backing are proven.

Original-time receipt pin: the owner constructs
`archive_original_receipt_pin.OriginalPublicationChannel` only from
a fresh delivered owner row on the original authenticated connected
AF_UNIX SOCK_SEQPACKET. It checks the exact sealed credential bytes,
durably advances the one-time installing fence and publishes the
create-once original dispatch record before the sole SCM_RIGHTS send.
Any loss or old installing row refuses a new channel or retry.
The application must send the canonical frame
{schema:"zog-archive-original-receipt-publication-v1",receipt:<canonical receipt>}
on THAT original socket, after original receipt sync/readback, before
retiring pending. Owner reads once within a finite timeout, rejects
ancillary descriptors and foreign identity, validates against original
request/delivery and stores the exact receipt SHA256, receipt ID and
original evidence commitment under its protected owner directory.
No receipt or dispatch temp promotion after uncertainty. No receipt
pin can be obtained by reading the app tree on recovery. The recovery
role checks the independently selected owner pin digest and exact
receipt ID under the original owner/app scope repeatedly before terminal
commit. App-side frame hook in the combined fixture is deliberately
test-only; archive-mirror must supply the reviewed actual writer/FD
adapter hook. Root-control must bind original socket/peer/process
provenance and integrate original owner delivery path. Do not enable
this original dispatch source primitive in a native sender until review.

The new tests use an actual original nonroot writer and actual SCM_RIGHTS
socket; a disposable hook emits the original receipt. The separate role
test exercises real held app and signer descriptors and receipt using
synthetic supervisor process facts/fd enumeration, unit and backing
proof. No claim of actual systemd sandbox isolation or native key
custody. Process/runtime, public fingerprint, signer/STATE pin, original
receipt pin, lock inode and backing mismatch hold. Actual native grant
issuance, scope selection, closure, key isolation and end-to-end
original-time publisher remain root-control/archive-mirror integration
and independent review gates; historical rows never adopted.


## Recovery role v2: independently observed namespace identities

The restricted recovery process has `CAP_DAC_OVERRIDE` only. The real
service-manager fixture demonstrated that it cannot inspect PID1 namespace
links. Keep that capability set: the role now observes only its own mount
and network namespace identities.

The trusted supervisor must supply `zog-archive-ack-recovery-role-v2` with
the additional exact `namespaces` record: `host_mnt`, `host_net`,
`selected_mnt`, and `selected_net`, each the corresponding canonical Linux
namespace link identity (`mnt:[number]` or `net:[number]`). The supervisor
independently measures the host baseline and selected process before
approving the existing full-grant digest. These observations are bound to
the same PID, start time, boot, invocation, cgroup, runtime and expiring
one-operation grant; the restricted process must not issue its own host
namespace approval.

On every role guard, the role checks its actual self namespace IDs against
the approved selected IDs and requires them to differ from the approved
host IDs. The process record no longer contains derived `private_mount`
or `private_network` booleans. Full process equality, grant digest, expiry,
runtime inventory, selected owner/key/receipt checks and one-operation
semantics remain required. V1, missing namespace observations, malformed
IDs and changed identities refuse before owner or signer use. There is no
v1 fallback, capability expansion or historical grant migration.

Root-control must select the exact successor role bytes and this v2 grant
contract before combined dispatch. The existing manager-admission fixture
uses its separate dummy-operation grant and already demonstrates the same
owner-observed namespace model; it is not full credential recovery. The
new role regressions exercise real self process/namespace reads with PID1
reads denied, but use fixture role constraints and host observations.
They do not establish native grant issuance, full supervisor dispatch,
STATE/key custody or application credential recovery acceptance.
