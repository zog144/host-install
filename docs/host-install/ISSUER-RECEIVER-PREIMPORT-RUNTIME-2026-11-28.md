# Task #45 — receiver runtime before any receiver import

The accepted PR #5 installed attester checks source files **after** importing
modules. That is adequate as a readback of the separately preverified
disposable #40 fixture; it is not a production runtime trust boundary.
Do not call it to bootstrap trust in a production interpreter/site tree.

## Proposed production boundary (source candidate, native NO-GO)

1. In an independently trusted build environment, select exact source
   revisions in the verifier (root-control #16, host-identify canonical v1,
   host-deploy #6, host-install #5), plus exact required controller/compiler
   dependencies and their transitive wheels for Linux x86_64 CPython 3.12.
   Resolve all PEP 508 requirements, versions, extras and markers against
   that target with an independently reviewed offline resolver. Verify
   complete source archive/build provenance and each wheel archive hash.
   Preserve its complete canonical dependency resolution report and each
   wheel's build-evidence record; no runtime resolver or network download.
   The actual production wheel closure has not yet been assembled.
2. Assemble a distinct root-owned capsule using complete flat wheel
   expansion (no generated scripts, no .data relocation in this candidate),
   with raw wheel RECORD identical to installed bytes. Reject unsupported
   wheel layout rather than skip a member; native packaging must review
   any needed extension to this scheme. Include all selected CPython
   interpreter/stdlib/native extension/dynamic loader/library/trust-store
   bytes in the candidate rootfs inventory. The manifest lists every
   directory and regular file with exact mode/size/SHA, all wheel archives,
   metadata/requirements and active dependency graph; retain the external
   approved manifest and canonical digest. The resolver/build evidence
   must be independently authenticated, not produced by trusting the
   installed wheel's own metadata or a self-rehashed mutable installation.
3. From the independent trusted OS environment, **before launching or
   importing any part of that capsule**, execute the independently pinned
   standalone verifier with the trusted OS interpreter using
   `-I -S -B`:

   ```sh
   /trusted/os/python3 -I -S -B /trusted/tools/verify_issuer_receiver_capsule.py \
     --capsule /protected/receiver-capsule \
     --manifest /protected/approval/receiver-manifest.json \
     --approved-manifest-sha256 '<independently-approved-digest>'
   ```

   The paths here are illustrative selections, not actual installed Host
   paths. The verifier does not import Zog, packaging, the candidate
   interpreter or receiver. It checks protected no-follow ancestry, exact
   inventory on a single device, hashes and metadata, full wheel ZIP and
   RECORD (including self-unhashed RECORD only), raw installed expansion,
   exact wheel metadata and retained dependency-resolution/build records,
   closed selected dependency graph and receiver/helper source fingerprints.
   It rejects unowned site files, archive duplicates, extra wheels, startup
   hooks, bytecode, foreign files, links, changed interpreter or libraries.
   The manifest is the independent approval boundary: a matching hash
   does not authenticate self-authored provenance. The verifier checks
   the resolver's recorded graph and exact input metadata; it does not
   itself evaluate PEP 508 markers or claim the build evidence is signed.
4. **Native requirement, not implemented by this PR:** root-control and
   host-install Work must stage a kernel-enforced immutable read-only
   release with verified backing identity (e.g. authenticated verity
   image), no writable aliases, and a separate trusted launch adapter.
   Bind the same exact root/capsule verified above to that adapter (avoid
   verification-to-exec replacement). Prove real ELF interpreter/loader
   and recursive library closure, actual CPython version/SOABI, and that
   no interpreter/library/config or import path resolves outside the
   accepted immutable runtime. Do not execute the target interpreter to
   establish its trust. Independently protect the verifier's own
   interpreter, stdlib, loader and source. A root-owned mutable tree,
   path string, checksum observation, or read-only bind with another
   writable alias is not sufficient. Stage exact runtime mount namespace,
   sealed root and only explicitly permitted credential/state/socket
   bindings; none may shadow import, loader or executable paths.
5. After the independent pre-import checks and kernel custody, the
   trusted adapter executes the selected Python with `-I -S -B`,
   sanitized environment (no PYTHON*, LD_PRELOAD/LD_LIBRARY_PATH or
   ambient hooks), fixed working directory, fixed launcher source and
   explicit import path set: /usr/lib/python3.12,
   /usr/lib/python3.12/lib-dynload, /opt/zog/receiver-site. CPython's
   implicit absent python312.zip path is not an executable import source;
   the fixed bootstrap must check the startup paths and then establish
   this exact list before importing the receiver. No site processing,
   arbitrary module/argv input or subprocess entrypoint from the
   unverified runtime. Establish the actual installed-byte and immutable
   release evidence at each start. The existing issuer grant, TLS/station
   signer, Host identity, STATE, current authority and durable receipt
   checks continue after this precondition. Do not disable any of them.

## Evidence and limitations

Source tests use the actual pinned receiver and receipt helper bytes in
synthetic flat wheels, synthetic dependencies/build records and a trap
target interpreter. They demonstrate a standalone trusted verifier
rejects altered runtime, installed or archive bytes, RECORD, dependency
closure and ambient hooks without executing target code. They are NOT a
compiled production capsule, authenticated OS loader closure, real mount
namespace, production dependency resolver proof, native attestation or
launch adapter. The report deliberately has
`receiver_imported=false`, `target_interpreter_executed=false`,
`native_immutable_mount_verified=false`,
`production_activation_authorized=false`.

Next: root-control Regular independent review of runtime format,
pre-import boundary and production adapter requirements; choose actual
capsule/immutable native mounting and resolve the full pinned wheel/ELF
closure before allowing production. Production activation remains false.
Task #40 independently accepted disposable test environment may proceed
with its separate preverified closure and synthetic credential. Do not
modify its exact accepted PR #5 source tuple, enable receiver flags or
touch native Host/issuer/SSM/Cloudflare state.
