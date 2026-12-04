# #4/#6 — upgrade issuer startup policy from the already-serving replacement

## Native starting point and scope

Work measured serving release `7f3df2dec4bb46d480754c58aa4c5113`,
whose selected transaction replaces original issuer main unit `ee3284…`
with `7276ac…`. Installed helper `313cb4d6…`, installed policy
`4a1bf5…`; original baseline and previous deployment records are retained.
The prior reviewed policy `54e3b4d0…` still requires a single direct
replacement when consumed by the old helper. Neither deleting the serving
transaction nor recapturing the baseline is supported.

The new one-way lineage helper preserves the original snapshot, backing,
identity, grant and read-only mount checks verbatim. The historical guard,
original recovered source, old deployment record and backup bytes remain
unchanged. New helper source SHA256
`824f6a7d2cf0ac00421d618992b15ab68d66025003a796884674365cc2e03e62`;
installed binding policy SHA256
`54e3b4d0ad8015fd125055384623313f6b7910b5b62636933a400b15b0587f4e`.
The helper executes the exact hashed policy source, not ambient imports
or cached bytecode. It reads normalized live systemd properties using
the stable/volatile command parser from host-deploy PR69 `09bd7c93`.
No changes to R5/Fonts package pins, independent selection or guarded
restore verifier interfaces. Actual host-deploy installation remains
independently approved.

## Owner anchor and supported upgrade

Under the existing exclusive privileged writer/mount/activation fence,
independently identify the current serving release, helper/policy and
original deployment/transaction records. Stop the compiler only with
separate authority. Work must read and externally verify full raw digests;
the abbreviated historical readback in this document is not an approval.
Use root-owned 0600 anchor JSON with exactly these fields:

- schema: zog-issuer-lineage-anchor-v1
- release_id: actual already-selected historical compiler ID
- baseline_sha256: original BASE/baseline.json raw SHA256
- deployment_record_sha256: original issuer-helper-rollback-20261123/record.json raw SHA256
- transaction_sha256: actual rollback/<release>/selection-transaction.json raw SHA256
- selection_sha256: actual rollback/<release>/approved-selection.json raw SHA256
- preservation_sha256: actual rollback/<release>/preservation.json raw SHA256
- serving_unit_sha256: actual live main-unit raw SHA256

The selected anchor must be independently approved by the Host owner;
do not construct authority from current files alone, and do not substitute
fixture values. Record the raw anchor-file digest outside the Host's
mutable selection area. If the original record, active helper, policy
backup, original baseline, retained historical approval or unit/drop-in/
effective composition differ, HOLD; never repair old evidence.

With exact reviewed operator installation and the service inactive/dead,
no manager job, execute only within the separately authorized fence:

```sh
<operator-python> -I -B -m zog.host_install.issuer_guard_lineage_deploy \
  --anchor <protected-owner-approved-anchor.json> \
  --expected-anchor-sha256 <independently-approved-raw-anchor-digest>
```

This requires the original active deployment record and one approved
historical anchor still serving (no selected R5 or Fonts). It accepts
only known previous policy hashes 4a1bf572… and 54e3b4d0… under their
actual original deployment record and retained backup. It validates the
original issuer snapshot and actual loaded service composition before
mutation. Read-only mount checks run at every real prestart inside the
service namespace, not the stopped operator's possibly different view.
A create-only protected anchor, previous record/helper/policy and exact
successor source are retained beside the original deployment record.
A separate lineage-upgrade.json records staged/active. A process death
after the new helper swap but before active commit denies startup; retry
the same approved anchor and exact bytes under the same fence. Do not
use the old stage/activate/restore commands to downgrade this lineage.
No automatic helper downgrade, baseline reset or service start.

## Sequential selection and reverse-order restore

Use the already reviewed R5 and Fonts installer profiles and their
externally approved canonical selections, stage/tree/receipt digests
and candidate-specific preservation operation. The new installer path
binds the selected predecessor release ID, raw transaction and approval
SHA256 and historical anchor into the new transaction while holding the
existing installer lock. Before selecting, require a uniquely connected
current lineage and next profile. R5 may follow only the historical
anchor; Fonts may follow only R5. At startup each selected edge is
independently checked against its protected original and staged fragment,
exact drop-ins, raw selection/receipt and stage evidence, immutable
historical anchor, explicit predecessor link and complete effective
composition. Only the unique tip may match the actual live main unit
and loaded manager properties. No timestamps, directory order or live
digest alone resolve ambiguous history. Unknown or incomplete transaction
states, extra guard/permit, disconnected history and multiple complete
successors HOLD. All original issuer protections still run before start.

Restore only the current tip. Existing guard-aware inspect_restored
runs before guard removal; interrupted rollback remains guarded and
the startup helper refuses until restoration is complete. Restore Fonts
to R5, then R5 to the historical anchor; all original receipts and
historical selected transaction remain unchanged. Do not restore the
historical anchor itself through this upgrade (a separate reviewed
policy-retirement procedure would be needed). No R5 release or Fonts
build is authorized by startup alone; terminal R5 readback and separate
Fonts authority remain required.

## Disposable acceptance scope

The single AL2023 fixture uses actual selected wheelhouses (run
46956947727), installed final-prefix trees, existing independent verifier,
preservation, installer and actual installed helper code at historical
anchor, R5, Fonts, restored R5 and restored historical anchor. Historical
compiler content and original anchor approval are synthetic; issuer
snapshot/backing and PID1 manager replies are simulated. Exercise active
upgrade interruption before commit and same-anchor retry, interrupted
guarded restore in each direction, ancestor rollback refusal, changed
predecessor link and two otherwise complete selected sibling branches.
Check original baseline, deployment and anchor receipt bytes unchanged.
No native service start, protected issuer storage, resource release,
Project mutation or build. Native Work must verify actual retained files,
exact real helper invocation in actual service namespace, backing/grant
and live manager/socket evidence under existing gates. Independent issuer
startup-policy and host-deploy/controller review required before Work
activation.
