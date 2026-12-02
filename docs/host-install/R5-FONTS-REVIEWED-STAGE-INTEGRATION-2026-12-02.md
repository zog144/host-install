# #4/#6 — independently verified offline stage integration (first slice)

Stacked on host-install PR65 ae264e9823f64e36c149018e97f3182a35f8bfc4.
Fixed artifact run 46956947727; host-deploy PR69 ef5932ae1b3d123062af69266e1e61ef9e891af5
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

## Remaining transaction integration (HOLD)

Host-deploy PR69 sibling predecessor/guard-aware restore request:
https://github.com/zog144/host-deploy/pull/69#issuecomment-7360584903.
The historical issuer binding accepts only a single retired runtime path;
Fonts after R5 requires actual protected sibling predecessor validation,
including the original selection/receipt and effective service composition.
Do not bypass that check or remove the persistent guard before restored
composition is independently read back. The installer issuer binding also
needs the matching successor. Selection and restore must bind the exact
reviewed stage receipt, candidate verifier and actual predecessor verifier
to durable transaction state and reject conflicting retry. No current
selection/rollback approval or live Host operation is implied.
