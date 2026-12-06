# Disposable recovery integration: two fresh invocations

The `Archive recovery two fresh invocations` workflow exercises the real
root-control supervisor and the v2 host-install recovery role in a disposable
GitHub hosted runner. It is a separate fixture from the existing manager
admission test, whose operations remain dummy operations.

The source selections for root-control, archive-mirror and host-identify are
immutable commits in `.github/workflows/archive-recovery-integration.yml`.
The host-install source is the pull request checkout. The supervisor also checks
the eleven critical companion Git blobs, while the full selected runtime is
inventoried by SHA-256 before the service starts.

## Execution and original delivery

`tests/acceptance/archive_recovery_integration_owner.py` is the trusted test
owner. It refuses to operate unless it is root on a GitHub hosted runner with
systemd as PID 1 and its fixed fixture paths and recovery unit are absent.
It creates a readonly runtime tmpfs, a separate readonly runtime-fault tmpfs,
and a fresh synthetic STATE tmpfs, using
the existing `nobody` account for the application. No account is created.
The STATE backend is selected as `partition` from its initial creation; an
existing root-directory binding is never repinned or reinterpreted.

The runtime contains copies of the runner's existing interpreter, standard
library, ELF loader, native-library closure, libseccomp, selected source and
installed dependencies. The loader is the actual process executable and the
interpreter is separately inventoried. Import roots are closed, without
symlinks, startup hooks or bytecode caches, and the runtime backing is remounted
readonly before use. Development source directories remain writable.

The original application runs as a fresh systemd process with its actual
InvocationID, PID, start time, cgroup, executable and command line selected by
the owner. One synthetic credential travels over the original connected Unix
socket through the real `original_channel` and `receive_verified_fd` adapters.
The application uses its actual file configuration and lease. After the
adapter returns and releases its original writer lock, the application waits
on the same socket until the owner finishes retaining the original receipt.
The rendezvous is bounded. Recovery never sends another credential FD.

## Independent grants and recovery

Each successful recovery starts a fresh invocation of the fixed
`zog-archive-ack-recovery.service`. Its bootstrap waits for the owner before
loading selected application code. The owner independently observes the
process and effective manager properties and publishes the protected canonical
selection and digest. The grant binds the actual process, unit, runtime,
host and selected namespace identities, selected STATE backing, original
owner and signer pins, authority, policy and original request, delivery and
receipt commitments.

Each fresh grant uses the existing 900-second maximum. The fixture service has
a 930-second wall bound to include the pre-grant rendezvous, and the owner waits
at most 940 seconds. Full runtime hashing remains active at every existing guard;
the repeated checks make this substantially heavier than the component tests.
The original request and delivery windows are unchanged.

The child calls the actual `recover_selected` entrypoint. Runtime and companion
verification precede Django application initialization and selected recovery
imports. Manager readback precedes hardening. The real capability, namespace,
file-descriptor, seccomp, runtime, backing and custody checks remain active;
the fixture does not replace those checks with test callbacks. Production
`LIVE_ACTIVATION` remains false.

Both recoveries share the same original binding, app files, locks, owner pin,
signer key and journals. The fixture requires signer high-water and owner
accepted count to advance `0 -> 1 -> 2`, signed sequences `[1, 2]`, distinct
nonces and process approvals, exactly one original delivery, the same original
receipt, and an unchanged installed owner ledger after the second recovery.
It also presents the first grant to another actual invocation and requires
refusal without journal or application changes.

Before the positive recoveries, the fixture checks altered critical source with
a recomputed byte inventory, a selected invocation with incorrect STATE backing,
and signer-key access attempts by unrelated root and application service roles.
These checks use the existing restricted service profiles and real supervisor
predicates. Their results are reported separately from the two successful
observations.

## Identity, runtime and original-inode refusals

The trusted owner runs eleven additional early rejection cases against the
same original delivery before the successful pair. Each uses a fresh actual
service invocation and the real supervisor. The seven selection cases first
validate the actual process and manager observations, then change exactly one
field in a deep copy and approve the complete negative selection:

- PID, process start ticks, cgroup or InvocationID: `wrong selected process`.
- Selected manager unit identity: `effective manager selection differs`.
- Selected mount or network namespace replaced by the owner's independently
  observed host namespace: `recovery namespaces differ or are not private`.

Namespace cases leave the actual process namespace fields intact, so they
reach the v2 namespace predicate. These are deliberately incorrect protected
fixture approvals, not evidence that an untrusted caller can issue an approval.

Three runtime cases copy the selected interpreter, `_ctypes` extension and
`libseccomp.so.2` into the separate fault tmpfs, append an inert ELF trailer,
and remount that backing readonly. With the recovery service stopped, the
owner binds one changed file over its selected runtime pathname. The approved
inventory and all original bytes remain unchanged. The selected loader is
never substituted. The child must report `runtime bytes differ` before the
later inventory walk or key use; an unrelated startup or nested-mount error
does not pass this case. Ordinary unmount restores the original file, which
is rechecked before another invocation. Development source is unaffected.

The eleventh early case retains the original application-lock inode in a
root-only holding directory on the same STATE mount, replaces the pathname
with a distinct empty inode of the same owner/mode, and requires the specific
original-custody identity refusal. The original inode is restored after the
child exits. The underlying original lock is never edited or repinned.

Every early case requires exactly one expected HOLD, exit status 1 and no
recovery success report. After restoration, complete STATE path/type/inode,
owner/mode/link/size and file-content snapshots must be unchanged; the signer
high-water and owner accepted count stay zero, with no pending or retired
challenge or terminal intent. Snapshot file digests remain private comparison
data and are never printed. Timestamps are excluded because reads and the
deliberate inode-retention renames can change them.

After the two successful recoveries, one final case substitutes a distinct
signer-key inode containing the same fresh synthetic key bytes, retaining the
original inode in the protected holding directory. This isolates inode custody
from key-content checks. No key bytes or key-content hashes are reported. The
actual signer must HOLD before reservation or signature: signer high-water and
accepted count remain two. The owner has already durably begun a fresh third
challenge at this point, so the test requires that pending challenge with
minimum sequence three, unchanged prior accepted events, and unchanged original
application/owner/signer records. It does not clear, retire or repair the pending
challenge. The original key inode is restored for inspection after child exit;
this binding performs no further recovery before ordinary whole-case cleanup.

The fixture bounds early selection/runtime refusals to 45 seconds, the app-lock
case to 120 seconds and the later signer-key case to 240 seconds. These fixture
waits do not alter the production grant or service limits. Complete acceptance
requires the admission-matrix marker, both positive recoveries, the final key
HOLD, the separate missing-receipt HOLD below, and successful cleanup/job exit.

## Interrupted publication

A separate fresh synthetic binding stops its original writer on entry to the
real receipt-publication function. The explicit test trace is confined to that
original writer; it does not trace recovery or replace production functions.
This leaves the real pending record and installed application files without an
original published receipt or retained owner receipt pin.

The resulting recovery must HOLD before signer reservation or observation
creation. The fixture compares the original pending file identity and bytes,
all original application files, owner ledger and observation journal before
and after refusal. Zero digest fields are deliberately invalid negative inputs;
they are never written as a replacement original receipt pin.

## Evidence limits

Workflow results establish only the checks actually completed on that runner
and exact source selection. The runtime and STATE are disposable test mounts,
and the credential, authority and signer key are fresh synthetic test data.
The test does not establish durable volume identity across boots, rollback
resistance, systemd 252 behavior, isolation from unrestricted administrator
root, or production activation. Existing dedicated source, mount-substitution
and unrelated-role tests retain their separate evidence. Review and adoption
of the component changes remain separate from running this fixture.

The owner removes the services and fixture mounts it created. Journals contain
bounded status, process identities, counters and digests, never credential or
private key contents.
