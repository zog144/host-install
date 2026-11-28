# Unified protected HTTPS issuer credential receiver — host adoption

**2026-11-28 — TASK #27 CORRECTED-RECEIVER SOURCE CANDIDATE; native credential delivery remains NO-GO.**

This supersedes the SSH-specific receiver/adoption design formerly carried by host-install PR #5 and root-control PR #13. The receiving side is an independently Enrolled Host. The Credential Authority is the separately approved Command-Center Host. No SSH identity, `known_hosts`, sshd Match User mapping, forced command, transport account, PTY or SSH broker socket is part of the supported receiver.

## Exact reviewed source tuple

- root-control PR #16 source: `7cea07336aacee09449597ac208ba5207ed2e51f`
  - `zog.root_control.issuer_https_receiver`: Git blob `d68af4e4b1f182f1c2eef6fc2dce785f8a0d7e98`
  - `zog.root_control.issuer_receipt_common`: Git blob `4c1fe6b37c95d3cd038aba0c8a0df3b71a55d13f`
  - retired `zog.root_control.issuer_cross_host` tombstone: Git blob `a1631150dd7df2cf10c36c953a9fcd6af9a3847e`
- host-deploy PR #6 source: `e4aca5ae832b6a8bc02795db650ada9dfd1224c8`
  - `zog.host_deploy.certificate_cross_host_admission`: Git blob `592983a3d299aaf1228248157fdea3908680f097`
  - `zog.host_deploy.certificate_cloudflare_canonical`: Git blob `62084be726e3678184e2319cbe75acc1d482877e`
  - retired custom-wire `zog.host_deploy.certificate_cloudflare_https_consumer` tombstone: Git blob `607372e25c860e18f8581e2dde2291dc2d074850`
- canonical protocol owner: host-identify 0.3.5 source `4a176373ff4cb47a66a8ab1b5fd3d6ff01ff2a3b`
  - `zog.host_identify.credential_delivery`: Git blob `02332127defe565e00e398b71ada50d5c2bdd4d6`
- station-access PR #11 canonical sender regression source (task #29 pairing): `22c17b34116c92d3ba21d55c7fafc4a21c279c70`
  - public credential-delivery vector: Git blob `227a043ffbf88489d2c8b65790058ef870e5c1bc`
  - unchanged shared interoperability test: Git blob `ca1701206507dbaaeccef049c930fac8ef5368f9`

The retained PR #10 shared vectors are byte-for-byte unchanged at the newer PR #11 commit. The station files are interoperability evidence only; they are not installed on the receiving Host and cannot become local authority by being checked out in CI. The receiving Host separately attests the installed canonical host-identify credential-delivery module because root-control executes that protocol implementation.

## Retained independent authority

The receiver preserves the already accepted Host UUID, installation UUID, STATE volume UUID, HostIdentity fingerprint, managed registry, independent station assignment signer pin, signed host-discover authority, host-install second owner ledger, certificate owner receipt, selected certificate-to-nginx policy, exact issuer UID/GID, original grant/storage IDs, immutable software view, credential UUID/revision and protected issuer storage.

The receiver profile is root-owned and purpose-scoped to `issuer-cloudflare-dns01`. It binds the HTTPS origin and independently installed TLS CA digest, station signer-pin digest, owner receipt digest, exact Host/install/STATE/registry, assignment/revision/receipt, consumer UID, issuer grant/storage and credential revision. The retained grant/storage values are the existing 32-lowerhex IDs; the HTTPS migration must not reinterpret or replace them as UUIDs.

The station authorization projection remains useful nonsecret authority evidence, but the receiving Host no longer requires the old same-host vault-reader peer UID/socket file merely to inspect it. The HTTPS receiver reads and validates the protected projection directly against the retained root approval. The Command-Center keeps its own local vault reader and broker isolation independently.

## Installed-byte and RECORD admission

`issuer_cross_host_adoption.attest_installed` requires root, the exact selected interpreter, no inherited `PYTHONPATH` or `PYTHONHOME`, protected one-link source and wheel-RECORD paths, exact Git blobs and exact RECORD SHA-256 entries. The receiving Host attests all four executable decision modules: the root-control HTTPS receiver and common protected-file helper plus host-deploy HTTPS owner admission and selected Cloudflare consumer.

This source migration does not silently repin the separately accepted certificate-controller root-control installation. Any actual receiver installation must preserve prior installation identities and independently prove the new reviewed bytes in the installed aggregate/standalone distribution.

## Transport-independent security checks retained

- exact current Host/installation/STATE/registry and HostIdentity fingerprint;
- independent TLS trust and station signer authority;
- current signed assignment, owner receipt and monotonic second owner ledger;
- exact purpose, consumer UID, credential revision, issuer grant/storage and policy;
- durable one-time request identity before outbound delivery;
- replay, rollback, same-revision substitution, stale/revoked/expired authority and source drift rejection;
- before/after authority and installed issuer recheck;
- bounded secret-free errors and audit;
- final secret installation only through the existing anonymous-FD `issuer_credentials.install_from_fd(expected_authorization_id=...)` path, retaining original issuer UID/GID, 0700 storage and atomic 0600 Cloudflare file semantics.

No generic root-control remote-command RPC is introduced.

## Canonical interoperability status

The receiver no longer carries a private HTTPS wire contract. Root-control PR #16 consumes the single canonical `zog.host_identify.credential_delivery` v0.3.5 protocol and is tested against station-access PR #10's exact public vectors. The fixed endpoints are the canonical credential-delivery v1 request, receipt and cancellation endpoints; authorization, request, delivery, installation receipt and cancellation bytes are validated by the canonical module.

host-deploy's draft modules remain a **transport-independent nonsecret owner/policy/consumer admission join**. They do not define or translate credential wire bytes. host-install must never manufacture a canonical receipt from a host-deploy object or accept a raw token body outside root-control's verified canonical delivery path.

Command-Center production activation remains a separate gate: station-access must still prove its protected HTTPS listener, durable server-side request/replay/revision ledger and vault isolation using the same canonical protocol. Source interoperability is PASS; live producer/native receiver acceptance is not.

## Native acceptance after protocol convergence

Work must install/read back exact source and RECORD identities, independently install and verify TLS/station authority pins, prove the genuine retained HostIdentity signer, exercise wrong origin/signer/Host/STATE/revision/purpose/UID/grant/storage negatives, durable request replay across crash/reboot, partial/truncated response, cancellation/uncertainty and before/after authority rotation. Use synthetic credentials before any real Cloudflare release. Only a separately approved root-selected operation may pass secret bytes by anonymous FD into the original issuer storage.

## RF5BGA and issuer-installation boundary

The retained issuer installation and all historical operations are immutable inputs to this migration. **Do not modify or re-prepare RF5BGA.** Its abandonment/recovery history and any future preparation require their own explicit authorization and repeat-safety review. This source work does not run Certbot, DNS, ACME, certificate publication, nginx reload, EC2/SSM mutation or a real credential transfer.

## Canonical owner-policy adoption — 2026-10-30

The source/RECORD manifest includes both the canonical nonsecret owner adapter and the retired custom-wire tombstone. The tombstone is attested only to prove retirement; it is not a transport entry point or fallback. Source attestation does not invoke delivery, establish native acceptance, or replace the independent signed authorization and durable ledger gates. The retained installation needs a separate exact-byte readback; `native_https_accepted` remains false.


## November 28 — task #27 corrected receiver, real wheel and same-revision deployment check

The new root-control PR #16 `7cea07336aacee09449597ac208ba5207ed2e51f`
updates **only the receiver module** pin to Git blob
`d68af4e4b1f182f1c2eef6fc2dce785f8a0d7e98`.
The common protected reader remains
`4c1fe6b37c95d3cd038aba0c8a0df3b71a55d13f`;
the retired SSH tombstone remains
`a1631150dd7df2cf10c36c953a9fcd6af9a3847e`.
Prior root receiver `d85aa7feb8a4db28249c5edde958d3d006e5e009`
and blob `4d3d11a874203336cb5bf386e78af20e6772d21f`
are **historical**, not credentials or authority for the corrected receiver.

The companion checked-out station-access PR #11 `22c17b34116c92d3ba21d55c7fafc4a21c279c70`
retains the exact original public canonical v1 vectors and adds actual Django
SecurityGate/ORM lost-ack readback tests. Root-control recovery reuses the
same receipt/cancel ID, preserves the original receipt body, and for an
expired cancellation window refreshes only created_at/expires_at with a
new HTTP nonce; station-access #29 source acceptance remains an independent
prerequisite to any joint Work test. This is **not** a new installation or
an old send replay. The receiver's `LIVE_NETWORK_ACTIVATION=False`
and this inspector's `native_https_accepted=False` must both remain so.

Host-deploy PR #6 is intentionally **unchanged**:
`e4aca5ae832b6a8bc02795db650ada9dfd1224c8` selects
`certificate_cross_host_admission` Git blob
`592983a3d299aaf1228248157fdea3908680f097`, canonical
Cloudflare owner adapter `62084be726e3678184e2319cbe75acc1d482877e`
and disabled legacy HTTPS consumer `607372e25c860e18f8581e2dde2291dc2d074850`.
The single canonical transport implementation remains
host-identify v0.3.5 `4a176373ff4cb47a66a8ab1b5fd3d6ff01ff2a3b`
with blob `02332127defe565e00e398b71ada50d5c2bdd4d6`.
Do not replace a common protocol field with an old draft from another repository.

The corrected root wheel is built from **the full exact root-control PR #16
checkout** and installed into a root-owned **disposable** temporary target
for Python 3.12 and 3.13. The test invokes the production
`issuer_cross_host_adoption._attest_module` against the genuinely installed
`issuer_https_receiver.py` and `issuer_receipt_common.py` and their actual
installed `root_control-*.dist-info/RECORD`; it checks module Git blobs,
module SHA-256, pip RECORD-hash rows, actual RECORD file SHA-256, root-owned
protected path and source. Tampered installed module and tampered RECORD
must both HOLD. The attester additionally binds distribution RECORD text
to the bytes from the checked on-disk RECORD file, refusing misleading
metadata cache. This is **disposable source/installed-wheel testing** only;
not proof of installed receiver bytes on either real Host.

After exact-head CI and independent review, **host-install Work** may
perform only separately authorized read-only attestation of the selected
native receiver revision, module bytes, installed wheel RECORD and dependency
modules, root-only runtime, original issuer UID/GID, STATE/grant/storage,
HostIdentity and independent station signer/TLS pins. **Host-deploy Work**
must inspect the exact same canonical owner-policy and retired-consumer
revision. For the *joint disposable test* after #29 acceptance, use a
synthetic Cloudflare credential and existing pair root receiver
`7cea0733...` / station sender `0d96a649...` with authentic canonical
signatures, real Django ledger/nonce transactions, loss of receipt and
cancellation 204 before/after commit, renewal of an expired cancellation's
validity window, reboot/restart recovery and zero second private-FD release.
Wrong request/cancel ID, changed authority/revision, lost operation record
and inaccessible existing issuer STATE all HOLD. No live Cloudflare token,
DNS/ACME, nginx, real Host SSM, automatic retry or network activation.
