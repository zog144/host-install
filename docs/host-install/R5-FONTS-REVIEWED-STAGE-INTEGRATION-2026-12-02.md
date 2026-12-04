# #4/#6 — independently verified offline stage integration (first slice)

Stacked on host-install PR65 ae264e9823f64e36c149018e97f3182a35f8bfc4.
Fixed artifact run 46956947727; host-deploy PR69 09bd7c939a3598c06e1ea6d29718c6c1aae29dae
defines the independent verifier interface. These are source integration
pins, not approval of a native installed host-deploy interpreter.

For a new **inert** final-prefix candidate, use the existing offline stage
command with the additional `--reviewed-wheelhouse` flag, the independently
verified operator installation of host-deploy, and the exact separately
approved manifest and protected inputs. R5: artifact 15645963101 /
0ea4c813d3477f7e1c2a624ab1b0e5ae520f75227218a44cce0ebb9cff3b4093.
Fonts: artifact 15645708575 /
0a41438614f246b085fa1938c04f2914d6a60441d1f2d6355c279c0dec3c76c4.
Both profiles retain their original package revisions.

The fixed verifier runs on the private copied wheelhouse under the existing
installer lock, before creation of the final release; repeat the independent
check before publishing a distinct reviewed-stage receipt. This receipt is
still not native selection approval. The older default staging path remains
for the same-run package production fixture; its v1 receipt cannot be
treated as reviewed-stage evidence. Existing staged directories must not be
rewritten, retroactively adopted, or reused.

`read_reviewed_stage` checks separate externally approved receipt and complete
tree digests, profile/release/service and independent run/artifact/source
identity, under the caller's existing installer lock and writer fence.
It cannot authorize selection and does not independently verify active
systemd composition or predecessor. No new start/stop/select/restore CLI
or change to historical Boot A selection behavior in this slice.

## Guarded selection and restoration (successor)

Verifier source pin: host-deploy PR69
09bd7c939a3598c06e1ea6d29718c6c1aae29dae, independently installed and
measured by the operator. Package inputs remain from run 46956947727.
Historical verifier/default schema unchanged.

1. Under owner-authorized exclusive writer/activation/mount fence, confirm
   inactive/dead/no job, independently measure actual stage receipt and
   installed tree. Only a reviewed-stage receipt is eligible; do not
   retroactively adopt an old v1 receipt or partial directory.
2. Preserve the actual effective predecessor with the existing
   `--preserve <candidate> --service zog-certbot-seed-root.service
   --original-runtime <actual-predecessor>` operation. Record the raw SHA256
   of candidate-specific preservation.json; retain the original unchanged.
3. Use the fixed verifier's installed inventory and the actual protected
   effective unit/drop-ins to construct the externally reviewed canonical
   selection. Its rollback.preservation_sha256 binds the raw preservation
   bytes, installed_tree_sha256 binds the actual reviewed-stage receipt
   and full tree; the independent profile pins bind the manifest and
   sources. Keep lane.enabled=false. No selection authorizes a build.
4. In the trusted operator Python (isolated, no bytecode), use:

```sh
<operator-python> -I -B -m zog.host_install.compiler_controller_versioned_install \
  --select --profile r5 --selection <protected-canonical-selection.json> \
  --expected-selection-sha256 <external-raw-selection-digest> \
  --stage-receipt-sha256 <external-raw-stage-receipt-digest>
```

For rollback use the identical arguments with `--restore`. The durable
transaction binds profile, stage digest, full tree, predecessor path and
preservation digest. Wrong receipt/selection/profile, or conflicting retry
refuses. Restoring installs the exact old unit and drop-ins, reloads the
manager, confirms inactivity and the loaded guard, calls the independent
`inspect_restored(selection)` while the guard still exists, then commits
restored before guard cleanup and final staged inspection. Interrupted
guarded restore can retry the same approved selection; never manually
delete the guard, alter receipts or fabricate a startup permit.

The disposable exact-artifact tests use both fixed profiles, actual pip
installed trees, actual preservation, installer and independent verifier,
with simulated manager readback; they do not start services or access real
issuer storage. They inject failure after guarded restore readback and
retry, and reject a rehashed wrong predecessor receipt before mutation.

**Native startup remains separate.** The changed issuer binding policy must
be independently reviewed and its installed bytes verified through the
existing policy deployment mechanism, not copied over the live helper.
The currently retained issuer startup helper still requires a unique selected
transaction and the original unit hash to match its protected issuer baseline.
Before R5 start, verify those conditions for the actual predecessor, installed
helper and receipts. If an earlier selected transaction exists or the original
unit differs from the issuer baseline, HOLD; do not rewrite the issuer
baseline or retire old transaction evidence manually. The subsequent Fonts
switch from R5 requires a separately reviewed multi-release startup-helper
lineage policy if those conditions do not hold. Native storage, mount, grant,
read-only path and startup gates remain independent. No live service action,
resource release, Fonts submission, or merging is authorized by this source.
