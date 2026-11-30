# Task #22 — matching compiler installer successor

Stacked on independently source-accepted installer PR #52 at
`ca169ef577958b8cedb78e82515bbb6273ac40a5`. The original issuer helper,
successor helper, issuer persistence policy, protected legacy runtime,
full service composition and guarded rollback source/tests remain unchanged.

**HOLD awaiting task #21.** The independent controller review accepts
root-control `4d1e3c0e18f9474f328d13fadb0688d8a63898a4` and
box-control `b5903779e72ea852a125a268dcd35189339dc4ae`.
Host-deploy PR #65 is still preparation pending the Boot A successor
and exact matching verifier. No partial tuple or new root daemon with
the old Boot A producer is selected here. The predecessor production
constants are intentionally unchanged until the full reviewed handoff.

The selection record at tests/acceptance/compiler_successor_selection.json
holds the accepted controller pair but null producer/verifier/inventory
fields. Both CI lanes must refuse before companion checkout or build
while status is awaiting-verifier. Once #21 supplies the complete exact
selection:
1. Independently check the verifier's complete selected revisions/digests,
   upstream producer binding, exact-head CI and handoff.
2. Atomically update selection, installer SOURCES and both workflow checkout
   sets to the same three revisions and verifier. Do not infer missing
   inventory hashes from earlier releases.
3. Run all source/issuer/rollback checks and disposable AL2023 actual
   wheel/RECORD/import and complete runtime inventory checks. Staging is
   synthetic service composition, not native issuer or PID1 acceptance.
4. The release identifier binds all three component revisions, exact
   verifier, actual checked-out installer SHA and Actions run/attempt.
   Preserve fresh archive SHA256, strict runtime tree SHA256, module and
   RECORD hashes, artifact identity and run logs. Reject output collision
   rather than overwrite earlier evidence. Never replace an existing live
   version path or rehash it under the new release.
5. Request host-deploy Regular #28 cross-review on the exact passing
   successor. Keep prior installer/verifier and all approved old rollback
   evidence available. No native dispatch, SSM, replay, build or service
   start is authorized.

## Next queued Regular task

After task #22 staging and handoff, correct host-install PR #55 under task
#50 per host-identify review
https://github.com/zog144/host-install/pull/55#pullrequestreview-6100344412 .
Every precommit retry must obtain fresh proof from the final service
account rather than rely on an earlier saved proof. Cover both rename and
cross-device copy, original key custody, interrupted retries and return to
host-identify for exact-head review. This is a queue record, not an
automatic background execution or a claim that the correction is done.

## Exact successor selection now supplied

Task #21 supplied the full tuple at host-deploy PR #65 `355012319dd5576e2aba99a69e61e84141e8e344`, exact CI #46198013645 PASS. [Independent installer-side review](https://github.com/zog144/host-deploy/pull/65#pullrequestreview-6100400299) accepts it for disposable staging. The selection, source constants, test and both checkout sets now select it; prior HOLD above is historical. CI selects the exact PR head, not a synthetic merge SHA. Await exact staging evidence and #28 review; native HOLD.

Third queued task #54: produce the real pinned Python 3.12 receiver closure under accepted pre-import verifier PR #54, with image-build/release-build; agree narrow writable credential/receipt paths with root-control before immutable runtime approval. Separate from #40 disposable test. See review https://github.com/zog144/host-install/pull/54#pullrequestreview-6100279414.
